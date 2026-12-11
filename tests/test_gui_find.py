"""
Edit → Find of the GUI (Shift+Ctrl+F): a find bar under the tabs of a project that searches the
Informations tab or the Questions tab, whichever is shown.

- The matching (``sysreseval.find``): case and accents ignored, the typographic spaces, quotes and
  hyphen found by their plain key, positions counted as a ``QTextCursor`` counts them.
- The Informations view: every match highlighted in the colours of the theme, the current one
  stronger and scrolled to, the search kept when the text is drawn again.
- The Questions view: every question searched, in its title and in the texts drawn for it, never
  in the answers; Next / Previous display another question when the match is there.
- Only what is drawn is found: the instructor fragments only while they are shown.
- The bar, the project widget that drives the two views, and the entry of the Edit menu.
Offscreen Qt.
"""
import json
import os
import sys
from pathlib import Path

import pytest

pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QRect, Qt, QTranslator  # noqa: E402
from PySide6.QtGui import QKeySequence, QTextCursor  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from SRE import params, theme_colors as T  # noqa: E402
from SRE.instructor_text import instructor, set_instructor_context  # noqa: E402
from sysreseval import find, theme  # noqa: E402
from sysreseval.find_bar import FindBar  # noqa: E402
from sysreseval.view.form_question_widget import FormQuestionWidget, shown_texts  # noqa: E402
from sysreseval.view.information_view import InformationsView  # noqa: E402
from sysreseval.view.questions_view import QuestionsView  # noqa: E402

_app = QApplication.instance() or QApplication([])

RUNNING = '20260101000000@@@test@@@user'
TRANSLATIONS = Path(__file__).parent.parent / 'translations'
LINUX_ONLY = pytest.mark.skipif(sys.platform != 'linux',
                                reason="ProjectWidget's sibling views load libc.so.6: Linux only")
TEXT_TYPE, FORM_TYPE, DUMMY_TYPE = 1, 2, 0


@pytest.fixture(autouse=True)
def the_theme_of_before():
    """Every test starts from, and leaves, the interface as the platform gives it."""
    theme._state["dark"] = theme.is_dark()
    yield
    theme.apply(T.THEME_SYSTEM)


@pytest.fixture
def translated():
    """Install the catalog of a language for the test: ``translated('de')``."""
    installed = []

    def install(lang):
        translator = QTranslator()
        assert translator.load(str(TRANSLATIONS / f'sysreseval_{lang}.qm'))
        _app.installTranslator(translator)
        installed.append(translator)
        _app.processEvents()

    yield install
    for translator in installed:
        _app.removeTranslator(translator)
    _app.processEvents()


def _shown(widget, width=700, height=300):
    widget.resize(width, height)
    widget.show()
    _app.processEvents()
    return widget


def _highlights(edit) -> list:
    """``(text highlighted, background)`` of each match drawn in a text widget, in document order."""
    drawn = [(s.cursor.selectionStart(), s.cursor.selectedText(), s.format.background().color().name())
             for s in edit.extraSelections()]
    return [(text, colour) for _, text, colour in sorted(drawn)]


def _colours(dark: bool = False) -> tuple:
    return T.color(T.FIND_MATCH_BG, dark), T.color(T.FIND_CURRENT_BG, dark)


def _current(edit, dark: bool = False) -> list:
    """The texts drawn as the current match in a text widget."""
    return [text for text, colour in _highlights(edit) if colour == _colours(dark)[1]]


def _heard(signal) -> list:
    """A list that gets one entry each time *signal* is emitted."""
    heard = []
    signal.connect(lambda *args: heard.append(args))
    return heard


# ----------------------------------------------------------------------------------------------
# The matching
# ----------------------------------------------------------------------------------------------

class TestMatching:
    TEXT = "Le Réseau et le reseau, RÉSEAU, réseau."

    def _found(self, text, needle, **options):
        return [text[start:end] for start, end in find.find_spans(text, needle, **options)]

    def test_case_and_accents_are_ignored(self):
        assert self._found(self.TEXT, "reseau") == ["Réseau", "reseau", "RÉSEAU", "réseau"]
        assert self._found(self.TEXT, "RÉSEAU") == ["Réseau", "reseau", "RÉSEAU", "réseau"]
        assert self._found("schön, Schon", "schon") == ["schön", "Schon"]

    def test_match_case_makes_the_case_count_only(self):
        assert self._found(self.TEXT, "reseau", match_case=True) == ["reseau", "réseau"]
        assert self._found(self.TEXT, "Reseau", match_case=True) == ["Réseau"]

    def test_typographic_characters_are_found_by_their_plain_key(self):
        text = "l’adresse : 10 %, “ici”, peut‑être !"
        assert self._found(text, "l'adresse : 10 %") == ["l’adresse : 10 %"]
        assert self._found(text, '"ici"') == ["“ici”"]
        assert self._found(text, "peut-etre !") == ["peut‑être !"]
        # and the other way round: what is copied from the text finds the plain writing
        assert self._found("l'adresse", "l’adresse") == ["l'adresse"]

    def test_the_text_compared_has_the_length_of_the_text(self):
        for text in ("Réseau", "İstanbul", "Straße", "cœur", "한국", "a\U0001F600b", "é"):
            for match_case in (False, True):
                assert len(find.fold(text, match_case)) == len(text), text

    def test_a_letter_made_of_letters_stays_whole(self):
        """A Hangul syllable decomposes into letters, not into a letter and its marks."""
        assert self._found("한국", "하") == []
        assert self._found("한국", "한") == ["한"]

    def test_matches_do_not_overlap(self):
        assert find.find_spans("aaaaa", "aa") == [(0, 2), (2, 4)]

    def test_nothing_to_search(self):
        assert find.find_spans("text", "") == []
        assert find.find_spans("", "text") == []
        assert find.find_spans("a b", " ") == [(1, 2)]

    def test_positions_are_those_of_a_text_cursor(self):
        """A character outside the Basic Multilingual Plane counts for two."""
        assert find.find_spans("\U0001F600 route \U0001F600 route", "route") == [(3, 8), (12, 17)]
        view = InformationsView("Une \U0001F600 route et \U0001F600\U0001F600 la route.")
        view.set_find("route")
        assert [text for text, _ in _highlights(view)] == ["route", "route"]

    def test_the_plain_text_of_a_text_that_is_not_displayed(self):
        markdown = ("## Titre\n\nUn *texte* avec `code`.\n\n| A | B |\n|---|---|\n| r1 | 10.0.0.1 |\n\n"
                    "```\nip route\n```\n\n1. un\n2. deux\n")
        assert find.plain_text(theme.content_html(markdown)) == InformationsView(markdown).toPlainText()


# ----------------------------------------------------------------------------------------------
# The Informations view
# ----------------------------------------------------------------------------------------------

COURSE = ("## Le réseau\n\nLe **Réseau** `10.0.0.0/24` et sa route.\n\n"
          "| Machine | Adresse |\n|---------|---------|\n| r1 | 10.0.0.1 |\n| r2 | 10.0.0.2 |\n\n"
          "```\nip route add default via 10.0.0.1\n```\n\n"
          + "Une ligne de plus.\n\n" * 60
          + "Fin du reseau.\n")


class TestInformationsView:
    @pytest.fixture
    def view(self):
        return _shown(InformationsView(COURSE))

    def test_every_match_is_highlighted_and_the_first_is_the_current_one(self, view):
        view.set_find("reseau")
        match, current = _colours()
        assert _highlights(view) == [("réseau", current), ("Réseau", match), ("reseau", match)]
        assert view.find_status() == (1, 3)
        assert {s.format.foreground().color().name() for s in view.extraSelections()} == {T.color(T.TEXT)}

    def test_in_a_table_and_in_a_code_block(self, view):
        view.set_find("10.0.0.1")
        assert [text for text, _ in _highlights(view)] == ["10.0.0.1", "10.0.0.1"]
        view.set_find("ip route add")
        assert view.find_status() == (1, 1)

    def test_next_and_previous_go_around(self, view):
        view.set_find("reseau")
        seen = []
        for _ in range(4):
            view.find_step(1)
            seen.append((view.find_status()[0], _current(view)))
        assert seen == [(2, ["Réseau"]), (3, ["reseau"]), (1, ["réseau"]), (2, ["Réseau"])]
        view.find_step(-1)
        view.find_step(-1)
        assert view.find_status() == (3, 3) and _current(view) == ["reseau"]

    def test_the_current_match_is_scrolled_to(self, view):
        bar = view.verticalScrollBar()
        assert bar.maximum() > 0
        view.set_find("reseau")
        assert bar.value() == 0                     # already on screen: nothing moves
        view.find_step(-1)                          # the last line of the text
        assert bar.value() > 0
        assert view.viewport().rect().contains(find.match_rect(view, view._find_spans[2]))
        view.find_step(1)
        assert view.viewport().rect().contains(find.match_rect(view, view._find_spans[0]))

    def test_a_match_on_screen_does_not_move_the_text(self):
        """The text scrolls only for a match that is not entirely shown."""
        view = _shown(InformationsView("A line.\n\n" * 12 + "First needle.\n\nA line.\n\nSecond needle.\n\n"
                                       + "A line.\n\n" * 60))
        bar = view.verticalScrollBar()
        view.set_find("needle")
        assert bar.value() > 0                      # below the first screen: scrolled to
        in_the_text = bar.value() + find.match_rect(view, view._find_spans[0]).top()
        view.set_find("")
        place = in_the_text - 10                    # the first one near the top of the view
        bar.setValue(place)
        view.set_find("needle")
        assert view.find_status() == (1, 2) and bar.value() == place
        view.find_step(1)                           # the second one, two lines below: on screen too
        assert view.find_status() == (2, 2) and bar.value() == place
        view.find_step(1)
        assert view.find_status() == (1, 2) and bar.value() == place

    def test_a_new_search_starts_from_what_is_on_screen(self, view):
        bar = view.verticalScrollBar()
        bar.setValue(bar.maximum())
        view.set_find("reseau")
        assert view.find_status() == (3, 3)
        assert bar.value() == bar.maximum()
        view.set_find("resea")                      # one letter less: the same place
        assert view.find_status() == (3, 3)

    def test_nothing_found(self, view):
        view.set_find("reseau")
        view.set_find("reseaux")
        assert view.find_status() == (0, 0) and view.extraSelections() == []
        view.find_step(1)
        assert view.find_status() == (0, 0)

    def test_an_empty_search_removes_the_highlights(self, view):
        view.set_find("reseau")
        view.set_find("")
        assert view.extraSelections() == [] and view.find_status() == (0, 0)
        heard = _heard(view.find_changed)
        view._render()
        assert view.extraSelections() == [] and heard == []

    def test_neither_the_text_nor_the_selection_of_the_user_changes(self, view):
        cursor = view.textCursor()
        cursor.setPosition(11)                      # "Le Réseau" of the second line: no whole match
        cursor.setPosition(15, QTextCursor.MoveMode.KeepAnchor)
        view.setTextCursor(cursor)
        html = view.toHtml()

        def selection():
            return view.textCursor().selectionStart(), view.textCursor().selectionEnd()

        assert selection() == (11, 15)
        view.set_find("reseau")
        assert selection() == (11, 15)
        for delta in (1, 1, -1):
            view.find_step(delta)
            assert selection() == (11, 15)
        view.set_find("")
        assert selection() == (11, 15) and view.toHtml() == html

    def test_match_case(self, view):
        view.set_find("Reseau", True)
        assert [text for text, _ in _highlights(view)] == ["Réseau"]

    def test_the_search_is_kept_when_the_text_is_drawn_again(self, view):
        view.set_find("reseau")
        view.find_step(1)
        heard = _heard(view.find_changed)
        view._on_font_size_changed(view._font_size + 2)
        assert view.find_status() == (2, 3) and _current(view) == ["Réseau"] and len(heard) == 1
        view.update_data("Un seul réseau ici.")     # info.json written again, or another language
        assert view.find_status() == (1, 1) and _current(view) == ["réseau"] and len(heard) == 2

    def test_the_colours_follow_the_theme(self, view):
        view.set_find("reseau")
        theme.apply(T.THEME_DARK)
        match, current = _colours(dark=True)
        assert _highlights(view) == [("réseau", current), ("Réseau", match), ("reseau", match)]
        assert {s.format.foreground().color().name() for s in view.extraSelections()} == {T.color(T.TEXT, True)}
        assert (match, current) != _colours(dark=False)

    def test_an_instructor_fragment_is_found_only_while_it_is_shown(self):
        set_instructor_context(True)
        view = _shown(InformationsView(instructor("The secret gateway.") + "\n\nThe public gateway."))
        view.set_find("gateway")
        assert view.find_status() == (1, 1)
        view.set_find("secret")
        assert view.find_status() == (0, 0)
        heard = _heard(view.find_changed)
        view.set_instructor_view(True)
        assert view.find_status() == (1, 1) and _current(view) == ["secret"] and len(heard) == 1
        view.set_instructor_view(False)
        assert view.find_status() == (0, 0) and view.extraSelections() == []


# ----------------------------------------------------------------------------------------------
# A form question
# ----------------------------------------------------------------------------------------------

FORMS = [
    "Address: @@{a:[0-9.]+}@@\n\nAnd the mask? @@{b:[0-9]+}@@ end",
    "Rate: @@{n~4:[0-9]+}@@ packets per @@{u~:s|min}@@ on average\n\nNotes:\n@@{notes:+3}@@",
    "Is it up? @@{up:checkbox}@@\n\nWhich one? @@{which:first|second}@@",
    "No field at all.",
]


class TestFormQuestionWidget:
    @pytest.mark.parametrize('description', FORMS)
    def test_the_texts_searched_are_those_of_the_browsers(self, description):
        for placeholder in (None, "Please choose"):
            widget = FormQuestionWidget(description, [], {}, font_size=12, placeholder=placeholder)
            assert [b._markdown_text for b in widget._browsers] == shown_texts(description, False, placeholder)

    def test_with_and_without_the_instructor_fragments(self):
        set_instructor_context(True)
        description = instructor("Hint one. @@{a:[0-9]+}@@ Hint two.") + " Public end. @@{b:[0-9]+}@@"
        for show in (False, True):
            widget = FormQuestionWidget(description, [], {}, font_size=12, show_instructor=show)
            assert [b._markdown_text for b in widget._browsers] == shown_texts(description, show)
        assert len(shown_texts(description, True)) == 2 and len(shown_texts(description, False)) == 1

    def test_the_matches_are_drawn_again_with_the_text(self):
        widget = FormQuestionWidget(FORMS[0], [], {}, font_size=12)
        first, second = widget._browsers[:2]
        widget.set_find([[(0, 7)], [(8, 12)]], (1, 0))
        match, current = _colours()
        assert _highlights(first) == [("Address", match)] and _highlights(second) == [("mask", current)]
        theme.apply(T.THEME_DARK)
        match, current = _colours(dark=True)
        assert _highlights(first) == [("Address", match)] and _highlights(second) == [("mask", current)]
        widget.apply_font_size(15)
        assert _highlights(first) == [("Address", match)] and _highlights(second) == [("mask", current)]
        widget.set_find([], None)
        assert first.extraSelections() == [] and second.extraSelections() == []
        widget.apply_font_size(12)
        assert first.extraSelections() == []

    def test_the_form_scrolls_to_the_current_match(self):
        description = "".join(f"Line {n} of the form: @@{{f{n}:[0-9]+}}@@\n\n" for n in range(40)) + "The end."
        widget = _shown(FormQuestionWidget(description, [], {}, font_size=12), 500, 200)
        assert widget._scroll.verticalScrollBar().maximum() > 0
        last = len(widget._browsers) - 1
        spans = find.find_spans(widget._browsers[last].toPlainText(), "end")
        widget.set_find([[]] * last + [spans], (last, 0))
        _app.processEvents()
        browser, area = widget._browsers[last], widget._scroll.viewport()
        rect = find.match_rect(browser, spans[0])
        assert widget._scroll.verticalScrollBar().value() > 0
        assert area.rect().contains(QRect(browser.viewport().mapTo(area, rect.topLeft()), rect.size()))


# ----------------------------------------------------------------------------------------------
# The Questions view
# ----------------------------------------------------------------------------------------------

def _question(number, title, description, kind=TEXT_TYPE, **fields):
    return {"title": title, "description": description, "question_hash": f"h{number}", "order": number * 100,
            "question_type": kind, **fields}


QUESTIONS = [
    _question(1, "Default route", "Which **route** leads out?"),
    _question(2, "Form", "Address of the router: @@{a:[0-9.]+}@@\n\nAnd the route back? @@{b:[0-9.]+}@@ end",
              FORM_TYPE, fields=[{"name": "a"}, {"name": "b"}]),
    _question(3, "Reading", "Nothing to find here.", DUMMY_TYPE),
    _question(4, "Last one", "The route, again the ROUTE."),
]
# "route" there: the title and the text of question 1, the two texts of the form ("router" too),
# twice in the text of question 4
ROUTES = [(0, 0), (0, 1), (1, 1), (1, 2), (3, 1), (3, 1)]


class TestQuestionsView:
    @pytest.fixture
    def view(self, tmp_pub_dir):
        return _shown(QuestionsView(QUESTIONS, RUNNING), 900, 400)

    def _places(self, view) -> list:
        return [match[:2] for match in view._find_matches]

    def _drawn(self, view) -> list:
        """The highlights of the question displayed: one list per text drawn."""
        if view._right_panel.currentIndex() == 1:
            return [_highlights(browser) for browser in view._current_form_widget._browsers]
        return [_highlights(view.question_text)]

    def _titles(self, view, dark=False) -> list:
        """The rows whose title is drawn as a match."""
        colour = _colours(dark)[0]
        rows = []
        for row in range(view.list_widget.count()):
            brush = view.list_widget.item(row).background()
            if brush.style() != Qt.BrushStyle.NoBrush:
                assert brush.color().name() == colour
                rows.append(row)
        return rows

    def test_every_question_is_searched_in_its_title_and_its_texts(self, view):
        view.set_find("route")
        assert self._places(view) == ROUTES
        assert view.find_status() == (1, 6) and view.list_widget.currentRow() == 0
        assert self._titles(view) == [0]
        match, _ = _colours()
        assert self._drawn(view) == [[("route", match)]]         # the current match is the title

    def test_a_title_is_one_match(self, tmp_pub_dir):
        view = QuestionsView([_question(1, "VLAN to VLAN", "A vlan, a VLAN.")], RUNNING)
        view.set_find("vlan")
        assert [match[:2] for match in view._find_matches] == [(0, 0), (0, 1), (0, 1)]

    def test_next_displays_the_question_of_the_match(self, view):
        view.set_find("route")
        match, current = _colours()
        steps = []
        for _ in range(6):
            view.find_step(1)
            steps.append((view.find_status()[0], view.list_widget.currentRow(), self._drawn(view)))
        assert steps == [
            (2, 0, [[("route", current)]]),
            (3, 1, [[("route", current)], [("route", match)], []]),
            (4, 1, [[("route", match)], [("route", current)], []]),
            (5, 3, [[("route", current), ("ROUTE", match)]]),
            (6, 3, [[("route", match), ("ROUTE", current)]]),
            (1, 0, [[("route", match)]]),
        ]

    def test_previous_goes_the_other_way_around(self, view):
        view.set_find("route")
        view.find_step(-1)
        assert view.find_status() == (6, 6) and view.list_widget.currentRow() == 3
        view.find_step(-1)
        view.find_step(-1)
        assert view.find_status() == (4, 6) and view.list_widget.currentRow() == 1
        assert [text for text, colour in self._drawn(view)[1] if colour == _colours()[1]] == ["route"]

    def test_what_is_counted_is_what_each_question_draws(self, view):
        """The texts of the questions that are not displayed are those their widgets draw."""
        for needle in ("route", "e", "the", "10"):
            view.set_find(needle)
            for row in range(len(QUESTIONS)):
                view.list_widget.setCurrentRow(row)
                counted = [sum(1 for match in view._find_matches if match[:2] == (row, segment))
                           for segment in range(1, len(self._drawn(view)) + 1)]
                assert [len(drawn) for drawn in self._drawn(view)] == counted, (needle, row)
                assert not any(match[0] == row and match[1] > len(counted) for match in view._find_matches)
                for drawn in self._drawn(view):
                    assert {find.fold(text) for text, _ in drawn} <= {find.fold(needle)}

    def test_a_new_search_starts_at_the_question_displayed(self, view):
        view.list_widget.setCurrentRow(3)
        view.set_find("route")
        assert view.find_status() == (5, 6) and view.list_widget.currentRow() == 3
        view.set_find("rout")                       # one letter less: the same place
        assert view.find_status() == (5, 6)

    def test_typing_goes_to_the_first_match_from_there(self, view):
        view.list_widget.setCurrentRow(2)
        view.set_find("again")
        assert view.find_status() == (1, 1) and view.list_widget.currentRow() == 3
        view.set_find("which")                      # nothing after: the first of the tab
        assert view.find_status() == (1, 1) and view.list_widget.currentRow() == 0

    def test_a_question_selected_by_hand(self, view):
        view.set_find("route")
        heard = _heard(view.find_changed)
        view.list_widget.setCurrentRow(3)           # it has matches: its first one
        assert view.find_status() == (5, 6) and len(heard) == 1
        view.list_widget.setCurrentRow(2)           # it has none
        assert view.find_status() == (0, 6) and len(heard) == 2
        assert self._drawn(view) == [[]]
        view.find_step(1)
        assert view.find_status() == (5, 6) and view.list_widget.currentRow() == 3
        view.list_widget.setCurrentRow(2)
        view.find_step(-1)
        assert view.find_status() == (4, 6) and view.list_widget.currentRow() == 1

    def test_around_the_ends_from_a_question_without_match(self, tmp_pub_dir):
        questions = [_question(1, "One", "none"), _question(2, "Two", "a route"), _question(3, "Three", "none")]
        view = QuestionsView(questions, RUNNING)
        view.set_find("route")
        view.list_widget.setCurrentRow(2)
        view.find_step(1)
        assert view.find_status() == (1, 1) and view.list_widget.currentRow() == 1
        view.list_widget.setCurrentRow(0)
        view.find_step(-1)
        assert view.find_status() == (1, 1) and view.list_widget.currentRow() == 1

    def test_the_answers_are_not_searched(self, view):
        view.answer_text.setPlainText("zebra in a text answer")
        view.list_widget.setCurrentRow(1)
        view._current_form_widget._text_fields['a'].setText("zebra")
        view.set_find("zebra")
        assert view.find_status() == (0, 0)
        view.list_widget.setCurrentRow(0)
        assert view.answer_text.toPlainText() == "zebra in a text answer"
        assert view.answer_text.extraSelections() == []

    def test_the_answers_are_left_as_typed(self, view):
        view.answer_text.setPlainText("my answer")
        view.set_find("route")
        for _ in range(7):
            view.find_step(1)
        view.set_find("")
        assert view.list_widget.currentRow() == 0 and view.answer_text.toPlainText() == "my answer"

    def test_an_empty_search_removes_everything(self, view):
        view.set_find("route")
        view.find_step(1)
        view.find_step(1)
        view.set_find("")
        assert view.find_status() == (0, 0) and self._titles(view) == []
        assert self._drawn(view) == [[], [], []] and view.list_widget.currentRow() == 1
        view.list_widget.setCurrentRow(0)
        assert self._drawn(view) == [[]]

    def test_match_case(self, view):
        view.set_find("ROUTE", True)
        assert view.find_status() == (1, 1) and view.list_widget.currentRow() == 3

    def test_the_search_is_kept_when_the_question_is_drawn_again(self, view):
        view.set_find("route")
        for _ in range(4):
            view.find_step(1)
        assert view.find_status() == (5, 6)
        view.set_word_wrap(True)
        assert view.find_status() == (5, 6)
        view._on_font_size_changed(view._font_size + 2)
        _, current = _colours()
        assert view.find_status() == (5, 6) and self._drawn(view)[0][0] == ("route", current)

    def test_the_questions_written_again(self, view):
        """info.json rewritten: the same search in the new texts, in the question displayed."""
        view.set_find("route")
        for _ in range(5):
            view.find_step(1)
        assert view.find_status() == (6, 6)
        heard = _heard(view.find_changed)
        changed = [dict(q) for q in QUESTIONS]
        changed[0]["description"] = "Which way leads out?"
        view.update_data(changed)
        assert view.list_widget.currentRow() == 3 and view.find_status() == (5, 5) and heard
        assert self._places(view) == ROUTES[:1] + ROUTES[2:] and self._titles(view) == [0]
        changed[3] = dict(changed[3], description="Nothing left.")
        view.update_data(changed)
        assert view.list_widget.currentRow() == 3 and view.find_status() == (0, 3)
        assert self._drawn(view) == [[]]

    def test_another_language(self, tmp_pub_dir):
        questions = [_question(1, {"en": "Gateway", "fr": "Passerelle"},
                               {"en": "Which gateway?", "fr": "Quelle passerelle ?"})]
        view = QuestionsView(questions, RUNNING)
        view.set_language_priority(['en'])
        view.set_find("passerelle")
        assert view.find_status() == (0, 0)
        view.set_language_priority(['fr', 'en'])
        assert view.find_status() == (1, 2) and self._titles(view) == [0]
        view.set_language_priority(['en'])
        assert view.find_status() == (0, 0) and self._titles(view) == []

    def test_an_instructor_fragment_is_found_only_while_it_is_shown(self, tmp_pub_dir):
        set_instructor_context(True)
        questions = [
            _question(1, "Gateway" + instructor(" (secret: 10.0.0.1)"),
                      "Which gateway?" + instructor("\n\nThe secret is out.")),
            _question(2, "Form", instructor("Secret hint. @@{a:[0-9]+}@@") + " Public end. @@{b:[0-9]+}@@",
                      FORM_TYPE, fields=[{"name": "a"}, {"name": "b"}]),
        ]
        view = QuestionsView(questions, RUNNING)
        view.set_find("secret")
        assert view.find_status() == (0, 0) and self._titles(view) == []
        view.set_instructor_view(True)
        assert self._places(view) == [(0, 0), (0, 1), (1, 1)] and self._titles(view) == [0]
        view.find_step(1)
        view.find_step(1)
        assert view.list_widget.currentRow() == 1
        assert [text for text, _ in self._drawn(view)[0]] == ["Secret"]
        view.set_instructor_view(False)
        assert view.find_status() == (0, 0) and self._titles(view) == []
        assert self._drawn(view) == [[]]

    def test_the_colours_follow_the_theme(self, view):
        view.set_find("route")
        view.find_step(1)
        theme.apply(T.THEME_DARK)
        match, current = _colours(dark=True)
        assert self._drawn(view) == [[("route", current)]] and self._titles(view, dark=True) == [0]
        view.find_step(1)
        assert self._drawn(view) == [[("route", current)], [("route", match)], []]
        theme.apply(T.THEME_LIGHT)
        match, current = _colours()
        assert self._drawn(view) == [[("route", current)], [("route", match)], []]
        assert self._titles(view) == [0]

    def test_a_long_question_is_scrolled_to_the_match(self, tmp_pub_dir):
        questions = [_question(1, "Long", "Top.\n\n" + "A line.\n\n" * 80 + "The needle.")]
        view = _shown(QuestionsView(questions, RUNNING), 900, 400)
        view.set_find("needle")
        browser = view.question_text
        assert browser.verticalScrollBar().value() > 0
        assert browser.viewport().rect().contains(find.match_rect(browser, (view._find_matches[0][2:])))


# ----------------------------------------------------------------------------------------------
# The bar
# ----------------------------------------------------------------------------------------------

class TestFindBar:
    def test_hidden_until_it_is_opened(self):
        bar = FindBar()
        assert bar.isHidden()
        bar.open()
        assert not bar.isHidden()

    def test_what_is_typed_is_searched_at_once(self):
        bar = FindBar()
        queries = _heard(bar.query_changed)
        bar.field.setText("ro")
        bar.match_case.setChecked(True)
        bar.field.setText("")
        assert queries == [("ro", False), ("ro", True), ("", True)] and bar.query() == ("", True)

    def test_the_keys_of_the_field(self):
        bar = FindBar()
        steps, closed = _heard(bar.step), _heard(bar.closed)
        bar.field.setText("route")
        QTest.keyClick(bar.field, Qt.Key.Key_Return)
        QTest.keyClick(bar.field, Qt.Key.Key_Return, Qt.KeyboardModifier.ShiftModifier)
        QTest.keyClick(bar.field, Qt.Key.Key_Enter)
        assert steps == [(1,), (-1,), (1,)] and closed == []
        QTest.keyClick(bar.field, Qt.Key.Key_Escape)
        assert len(closed) == 1 and bar.field.text() == "route"

    def test_the_buttons(self):
        bar = FindBar()
        steps, closed = _heard(bar.step), _heard(bar.closed)
        bar.field.setText("route")
        bar.set_status(1, 3)
        bar.next_button.click()
        bar.previous_button.click()
        bar.close_button.click()
        assert steps == [(1,), (-1,)] and len(closed) == 1

    def test_the_counter(self):
        bar = FindBar()
        bar.set_status(0, 0)
        assert bar.status_label.text() == "" and not bar.next_button.isEnabled()
        bar.field.setText("route")
        bar.set_status(0, 0)
        assert bar.status_label.text() == "No result"
        assert not bar.next_button.isEnabled() and not bar.previous_button.isEnabled()
        bar.set_status(3, 12)
        assert bar.status_label.text() == "3 of 12" and bar.next_button.isEnabled()
        bar.set_status(0, 12)
        assert bar.status_label.text() == "Matches: 12" and bar.previous_button.isEnabled()

    @pytest.mark.parametrize('lang, texts', [
        ('fr', ("Rechercher", "Précédent", "Suivant", "Respecter la casse", "Fermer",
                "Aucun résultat", "3 sur 12", "Résultats : 12")),
        ('de', ("Suchen", "Vorheriger Treffer", "Nächster Treffer", "Groß-/Kleinschreibung beachten", "Schließen",
                "Keine Treffer", "3 von 12", "Treffer: 12")),
    ])
    def test_in_french_and_in_german(self, translated, lang, texts):
        bar = FindBar()
        bar.field.setText("route")
        bar.set_status(3, 12)
        assert bar.status_label.text() == "3 of 12"
        translated(lang)                            # while the bar exists: it follows
        find_, previous, next_, case, close, none, some, total = texts
        assert bar.field.placeholderText() == find_
        assert (bar.previous_button.toolTip(), bar.next_button.toolTip()) == (previous, next_)
        assert bar.match_case.text() == case and bar.close_button.toolTip() == close
        assert bar.status_label.text() == some
        bar.set_status(0, 12)
        assert bar.status_label.text() == total
        bar.set_status(0, 0)
        assert bar.status_label.text() == none


# ----------------------------------------------------------------------------------------------
# The project widget and the main window (Linux: the terminals view)
# ----------------------------------------------------------------------------------------------

INFORMATIONS = "## The network\n\nThe default route goes through `r1`.\n\nAnother route.\n"


def _write_info(project_dir: Path, questions=QUESTIONS, **fields):
    (project_dir / params.info_json_name).write_text(json.dumps({
        "lab_name": "test", "machines": [], "informations": INFORMATIONS, "questions": questions, **fields}))


@pytest.fixture
def project_dir(tmp_pub_dir):
    directory = Path(params.sre_projects_dir) / RUNNING
    directory.mkdir(parents=True)
    return directory


@LINUX_ONLY
class TestProjectWidget:
    @pytest.fixture
    def widget(self, project_dir):
        from sysreseval.project_widget import ProjectWidget
        _write_info(project_dir)
        return _shown(ProjectWidget(project_dir), 1000, 600)

    def _show_tab(self, widget, view):
        widget._tabs.setCurrentWidget(view)
        _app.processEvents()

    def test_only_on_the_two_tabs_searched(self, widget):
        searchable = {widget._tabs.indexOf(widget._info_view), widget._tabs.indexOf(widget._questions_view)}
        for index in range(widget._tabs.count()):
            widget._tabs.setCurrentIndex(index)
            assert widget.can_find() == (index in searchable), widget._tabs.tabText(index)
            widget.open_find()
            assert widget._find_bar.isHidden() == (index not in searchable)
            widget.close_find()

    def test_the_bar_searches_the_tab_shown(self, widget):
        self._show_tab(widget, widget._info_view)
        widget.open_find()
        bar = widget._find_bar
        assert not bar.isHidden() and bar.field.hasFocus()
        bar.field.setText("route")
        assert len(widget._info_view.extraSelections()) == 2 and bar.status_label.text() == "1 of 2"
        QTest.keyClick(bar.field, Qt.Key.Key_Return)
        assert bar.status_label.text() == "2 of 2"
        bar.match_case.setChecked(True)
        bar.field.setText("Route")
        assert bar.status_label.text() == "No result" and widget._info_view.extraSelections() == []

    def test_from_one_tab_to_the_other(self, widget):
        self._show_tab(widget, widget._info_view)
        widget.open_find()
        bar, questions = widget._find_bar, widget._questions_view
        bar.field.setText("route")
        self._show_tab(widget, questions)
        assert not bar.isHidden() and bar.field.text() == "route"
        assert widget._info_view.extraSelections() == [] and widget._info_view.find_status() == (0, 0)
        assert bar.status_label.text() == "1 of 6"
        QTest.keyClick(bar.field, Qt.Key.Key_Return)
        QTest.keyClick(bar.field, Qt.Key.Key_Return)
        assert bar.status_label.text() == "3 of 6" and questions.list_widget.currentRow() == 1
        self._show_tab(widget, widget._info_view)
        assert questions.find_status() == (0, 0) and bar.status_label.text() == "1 of 2"

    def test_another_tab_closes_the_bar(self, widget):
        self._show_tab(widget, widget._questions_view)
        widget.open_find()
        widget._find_bar.field.setText("route")
        self._show_tab(widget, widget._machines_view)
        assert widget._find_bar.isHidden() and widget._questions_view.find_status() == (0, 0)
        self._show_tab(widget, widget._questions_view)
        assert widget._find_bar.isHidden() and widget._questions_view.find_status() == (0, 0)
        widget.open_find()                          # the text of the last search is searched again
        assert widget._find_bar.field.text() == "route" and widget._questions_view.find_status() == (1, 6)

    def test_escape_closes_it(self, widget):
        self._show_tab(widget, widget._info_view)
        widget.open_find()
        widget._find_bar.field.setText("route")
        QTest.keyClick(widget._find_bar.field, Qt.Key.Key_Escape)
        assert widget._find_bar.isHidden() and widget._info_view.extraSelections() == []
        widget._info_view._render()
        assert widget._info_view.extraSelections() == []

    def test_the_counter_follows_a_question_selected_by_hand(self, widget):
        self._show_tab(widget, widget._questions_view)
        widget.open_find()
        widget._find_bar.field.setText("route")
        widget._questions_view.list_widget.setCurrentRow(2)
        assert widget._find_bar.status_label.text() == "Matches: 6"
        widget._questions_view.list_widget.setCurrentRow(3)
        assert widget._find_bar.status_label.text() == "5 of 6"

    def test_the_counter_follows_info_json(self, widget, project_dir):
        self._show_tab(widget, widget._info_view)
        widget.open_find()
        widget._find_bar.field.setText("route")
        assert widget._find_bar.status_label.text() == "1 of 2"
        _write_info(project_dir, informations="One route only.")
        os.utime(project_dir / params.info_json_name, (1, 1))
        assert widget.refresh()
        assert widget._find_bar.status_label.text() == "1 of 1"

    def test_a_project_without_question(self, project_dir):
        from sysreseval.project_widget import ProjectWidget
        _write_info(project_dir, questions=[])
        widget = _shown(ProjectWidget(project_dir), 1000, 600)
        widget._tabs.setCurrentWidget(widget._info_view)
        widget.open_find()
        widget._find_bar.field.setText("route")
        assert widget._find_bar.status_label.text() == "1 of 2"


@LINUX_ONLY
class TestMainWindow:
    @pytest.fixture
    def window(self, project_dir, monkeypatch):
        from sysreseval import main_window
        _write_info(project_dir)
        monkeypatch.setattr(main_window.util, 'local_username', lambda: 'user')
        win = main_window.MainWindow()
        win._timer.stop()
        win.show()
        _app.processEvents()
        yield win
        win.close()
        win.deleteLater()
        _app.processEvents()

    def _project(self, window):
        from sysreseval.project_widget import ProjectWidget
        project = window.tabs.currentWidget()
        assert isinstance(project, ProjectWidget)
        return project

    def test_the_entry_of_the_edit_menu(self, window):
        actions = [action for action in window._edit_menu.actions() if not action.isSeparator()]
        assert actions[-1] is window._find_action and actions[-2] is window._paste_action
        assert window._find_action.text() == "Find…"
        assert window._find_action.shortcut() == QKeySequence("Ctrl+Shift+F")
        others = [a.shortcut() for menu in (window._file_menu, window._edit_menu) for a in menu.actions()
                  if a is not window._find_action]
        assert window._find_action.shortcut() not in others

    def test_enabled_on_the_tabs_it_searches(self, window):
        project = self._project(window)
        for view, enabled in ((project._info_view, True), (project._schema_view, False),
                              (project._questions_view, True), (project._eval_view, False)):
            project._tabs.setCurrentWidget(view)
            window._update_edit_menu()
            assert window._find_action.isEnabled() == enabled

    def test_it_opens_the_bar_of_the_current_project(self, window):
        project = self._project(window)
        project._tabs.setCurrentWidget(project._info_view)
        window._find_action.trigger()
        assert not project._find_bar.isHidden()
        project.close_find()
        project._tabs.setCurrentWidget(project._schema_view)
        window._find_action.trigger()               # the shortcut, on a tab that is not searched
        assert project._find_bar.isHidden()

    def test_the_shortcut(self, window):
        project = self._project(window)
        project._tabs.setCurrentWidget(project._questions_view)
        window.activateWindow()
        project._questions_view.answer_text.setFocus()
        _app.processEvents()
        QTest.keyClick(project._questions_view.answer_text, Qt.Key.Key_F,
                       Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
        _app.processEvents()
        assert not project._find_bar.isHidden()
        assert project._questions_view.answer_text.toPlainText() == ""

    def test_the_shortcut_after_the_menu_was_opened_on_another_tab(self, window):
        """The entry is grey only while the menu shows it: a disabled action ignores its
        shortcut, and the menu is not opened again when the tab changes."""
        project = self._project(window)
        project._tabs.setCurrentWidget(project._schema_view)
        window._edit_menu.aboutToShow.emit()
        assert not window._find_action.isEnabled()
        window._edit_menu.aboutToHide.emit()
        project._tabs.setCurrentWidget(project._info_view)
        window.activateWindow()
        project._info_view.setFocus()
        _app.processEvents()
        QTest.keyClick(project._info_view, Qt.Key.Key_F,
                       Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
        _app.processEvents()
        assert not project._find_bar.isHidden() and project._find_bar.field.hasFocus()
        project.close_find()
        project._tabs.setCurrentWidget(project._schema_view)    # and still nothing there
        QTest.keyClick(project._schema_view, Qt.Key.Key_F,
                       Qt.KeyboardModifier.ControlModifier | Qt.KeyboardModifier.ShiftModifier)
        _app.processEvents()
        assert project._find_bar.isHidden()

    def test_nothing_while_the_projects_are_not_on_screen(self, window):
        project = self._project(window)
        project._tabs.setCurrentWidget(project._info_view)
        window._stacked.setCurrentIndex(1)          # the logo page: an exam that waits
        window._update_edit_menu()
        assert not window._find_action.isEnabled()
        window._find_action.trigger()
        assert project._find_bar.isHidden()

    def test_without_project(self, tmp_pub_dir, monkeypatch):
        from sysreseval import main_window
        Path(params.sre_projects_dir).mkdir()
        monkeypatch.setattr(main_window.util, 'local_username', lambda: 'user')
        win = main_window.MainWindow()
        win._timer.stop()
        win._update_edit_menu()
        assert not win._find_action.isEnabled()
        win._find_action.trigger()
        win.close()
        win.deleteLater()
        _app.processEvents()

    def test_in_french(self, window, translated):
        translated('fr')
        assert window._find_action.text() == "Rechercher…"
