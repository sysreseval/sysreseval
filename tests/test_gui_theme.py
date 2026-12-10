"""
The theme of the GUI (Settings → Interface → Theme): light, dark, or the colour scheme of the
desktop.  The light theme is the look of before: nothing of the application is touched, and every
colour the views paint is the literal they had.  In the dark theme the palette is dark and the
views take their colours from ``SRE.theme_colors``; they follow a change at once.  The terminals
follow the theme unless the user chose a scheme (``[terminal] colors``; a white on black chosen
before the themes is carried over).
Offscreen Qt: the platform has no dark palette of its own, so the one of ``theme_colors.PALETTES``
is set, as on a desktop that cannot be asked for a colour scheme.
"""
import os
import re
import sys
from pathlib import Path

import pytest

pytest.importorskip('PySide6')
pytest.importorskip('graphviz')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from graphviz import Graph  # noqa: E402
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtGui import QColor, QImage, QPalette  # noqa: E402
from PySide6.QtWidgets import QApplication, QComboBox, QPushButton  # noqa: E402

from SRE import params, theme_colors as T  # noqa: E402
from SRE.instructor_text import instructor, set_instructor_context  # noqa: E402
from sysreseval import settings, theme  # noqa: E402
from sysreseval.settings_dialog import SettingsDialog  # noqa: E402
from sysreseval.view.apply_config_view import ApplyConfigView  # noqa: E402
from sysreseval.view.evaluations_view import EvaluationView  # noqa: E402
from sysreseval.view.form_question_widget import FormQuestionWidget  # noqa: E402
from sysreseval.view.information_view import InformationsView  # noqa: E402
from sysreseval.view.machines_view import MachinesView  # noqa: E402
from sysreseval.view.questions_view import QuestionsView  # noqa: E402
from sysreseval.view.schema_view import SchemaView  # noqa: E402
from sysreseval.view.switches_view import SwitchesView  # noqa: E402

_app = QApplication.instance() or QApplication([])

RUNNING = '20260101000000@@@test@@@user'
LINUX_ONLY = pytest.mark.skipif(sys.platform != 'linux',
                                reason="the terminals view and the main window load libc.so.6: Linux only")
GRAPHICS = Path(__file__).parent.parent / 'graphics'

# the colours of before the themes, as the views painted them
GREEN, RED, ORANGE = '#c8f0c8', '#f0c8c8', '#ffd9a0'
MACHINES = [
    {"name": "m1", "allow_connection": True, "bridged": True, "x11_host": False, "hidden": False, "ports": [],
     "interfaces": [{"network": "lan", "interface_name": "eth0"}]},
    {"name": "m2", "allow_connection": False, "bridged": False, "x11_host": True, "hidden": False, "ports": [],
     "interfaces": [{"network": "lan", "interface_name": "eth0"}]},
    {"name": "probe", "allow_connection": False, "bridged": False, "x11_host": False, "hidden": True, "ports": [],
     "interfaces": [{"network": "lan", "interface_name": "eth0"}]},
]
SWITCHES = [{"name": "lan", "mode": "managed", "allow_connection": True},
            {"name": "closed", "mode": "managed", "allow_connection": False}]
PARTS = [{'title': 'p1', 'description': 'Part one'}]
ELEMENTS = [
    {'title': 'good', 'description': 'All of it', 'grade': 4, 'max_grade': 4, 'grade_part': 'p1',
     'scope': params.BOTH_EVAL_SCOPE, 'bonus': False},
    {'title': 'half', 'description': 'Half of it', 'grade': 2, 'max_grade': 4, 'grade_part': 'p1',
     'scope': params.BOTH_EVAL_SCOPE, 'bonus': False},
    {'title': 'bad', 'description': 'None of it', 'grade': 0, 'max_grade': 4, 'grade_part': 'p1',
     'scope': params.BOTH_EVAL_SCOPE, 'bonus': False},
]
STATES = {"broken": {"en": "Break the route"}, "final": {"en": "Apply the solution"}}


@pytest.fixture(autouse=True)
def the_theme_of_before():
    """Every test starts from, and leaves, the interface as the platform gives it: no palette of
    ours, nothing asked from the desktop, no listener of a test."""
    theme._state["dark"] = theme.is_dark()
    yield
    theme.apply(T.THEME_SYSTEM)
    assert not theme._state["own_palette"] and not theme._state["scheme_asked"]


@pytest.fixture
def own_settings(tmp_path, monkeypatch):
    """The settings of an account that never ran the GUI, kept in a file of the test; returns
    that file.  ``own_settings.write_text(...)`` + ``settings.load()`` = an account with a file."""
    path = tmp_path / 'config' / 'sysreseval'
    monkeypatch.setattr(settings, '_CONFIG_FILE', path)
    monkeypatch.setattr(settings, '_cfg', settings.configparser.ConfigParser())
    # no listener of another test file: a view of theirs, gone since, would be told of a font size
    for listeners in ('_theme_listeners', '_content_font_size_listeners', '_system_font_size_listeners',
                      '_language_listeners'):
        monkeypatch.setattr(settings, listeners, [])
    return path


def _stored(path: Path) -> settings.configparser.ConfigParser:
    parser = settings.configparser.ConfigParser()
    parser.read(path)
    return parser


def _an_account_with(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    settings._cfg.read(path)


@pytest.fixture
def changes():
    """The ``is_dark()`` of each ``theme.notifier.changed`` heard during the test."""
    heard = []

    def hear():
        heard.append(theme.is_dark())

    theme.notifier.changed.connect(hear)
    yield heard
    theme.notifier.changed.disconnect(hear)


def _window(palette=None) -> str:
    return (palette or _app.palette()).color(QPalette.ColorRole.Window).name()


class TestSettings:
    def test_light_until_the_user_chooses(self, own_settings):
        assert params.interface_theme == T.THEME_LIGHT
        assert settings.get_theme() == T.THEME_LIGHT
        assert not own_settings.exists()                                # reading writes nothing

    @pytest.mark.parametrize('chosen', T.THEMES)
    def test_the_choice_is_stored(self, own_settings, chosen):
        settings.set_theme(chosen)
        assert settings.get_theme() == chosen
        assert _stored(own_settings).get('interface', 'theme') == chosen

    @pytest.mark.parametrize('stored', ['', 'Dark', 'black', '1'])
    def test_a_value_that_is_no_theme_reads_as_the_default(self, own_settings, stored):
        _an_account_with(own_settings, f'[interface]\ntheme = {stored}\n')
        assert settings.get_theme() == T.THEME_LIGHT

    def test_a_value_that_is_no_theme_is_not_stored(self, own_settings):
        settings.set_theme(T.THEME_DARK)
        settings.set_theme('black')
        assert settings.get_theme() == T.THEME_DARK
        assert _stored(own_settings).get('interface', 'theme') == T.THEME_DARK

    def test_the_listeners_hear_a_change_only(self, own_settings):
        heard = []
        settings.add_theme_listener(heard.append)
        settings.set_theme(T.THEME_LIGHT)                               # what it already was
        assert heard == []
        settings.set_theme(T.THEME_DARK)
        settings.set_theme(T.THEME_DARK)
        settings.set_theme(T.THEME_SYSTEM)
        assert heard == [T.THEME_DARK, T.THEME_SYSTEM]

    def test_the_other_settings_of_the_section_are_kept(self, own_settings):
        _an_account_with(own_settings, '[interface]\nfont_size = 14\nlanguage_priority = de,en\n')
        settings.set_theme(T.THEME_DARK)
        stored = _stored(own_settings)
        assert stored.get('interface', 'font_size') == '14'
        assert stored.get('interface', 'language_priority') == 'de,en'


class TestTerminalColours:
    def test_the_theme_by_default(self, own_settings):
        assert params.terminal_color_scheme == T.TERMINAL_THEME
        assert settings.get_terminal_colors() == T.TERMINAL_THEME

    def test_white_on_black_chosen_before_the_themes_is_kept(self, own_settings):
        _an_account_with(own_settings, '[terminal]\nfont_size = 12\ncolor_scheme = white_on_black\n')
        assert settings.get_terminal_colors() == T.TERMINAL_WHITE_ON_BLACK

    def test_black_on_white_of_before_the_themes_follows_the_theme(self, own_settings):
        """The dialog of before wrote the scheme at every OK: a stored black on white is not a
        choice.  In the light theme the terminals are what they were."""
        _an_account_with(own_settings, '[terminal]\nfont_size = 12\ncolor_scheme = black_on_white\n')
        assert settings.get_terminal_colors() == T.TERMINAL_THEME
        assert theme.terminal_colors() == ('black', 'white')

    @pytest.mark.parametrize('chosen', T.TERMINAL_SCHEMES)
    def test_a_choice_made_now_wins_over_the_old_key(self, own_settings, chosen):
        _an_account_with(own_settings, f'[terminal]\ncolors = {chosen}\ncolor_scheme = white_on_black\n')
        assert settings.get_terminal_colors() == chosen

    def test_an_unknown_value_follows_the_theme(self, own_settings):
        _an_account_with(own_settings, '[terminal]\ncolors = green_on_black\n')
        assert settings.get_terminal_colors() == T.TERMINAL_THEME

    @pytest.mark.parametrize('chosen, for_an_older_gui', [
        (T.TERMINAL_THEME, T.TERMINAL_BLACK_ON_WHITE),
        (T.TERMINAL_BLACK_ON_WHITE, T.TERMINAL_BLACK_ON_WHITE),
        (T.TERMINAL_WHITE_ON_BLACK, T.TERMINAL_WHITE_ON_BLACK)])
    def test_save_writes_both_keys(self, own_settings, chosen, for_an_older_gui):
        """``color_scheme`` is what a GUI of before the themes reads in the same file."""
        settings.save(13, chosen)
        stored = _stored(own_settings)
        assert stored.get('terminal', 'colors') == chosen
        assert stored.get('terminal', 'color_scheme') == for_an_older_gui
        assert stored.get('terminal', 'font_size') == '13'
        assert settings.get_terminal_colors() == chosen

    def test_following_the_theme_after_white_on_black(self, own_settings):
        """Chosen again in the dialog, *Same as the interface* is not undone by the old key."""
        _an_account_with(own_settings, '[terminal]\ncolor_scheme = white_on_black\n')
        settings.save(12, T.TERMINAL_THEME)
        assert settings.get_terminal_colors() == T.TERMINAL_THEME

    @pytest.mark.parametrize('chosen, in_light, in_dark', [
        (T.TERMINAL_THEME, ('black', 'white'), ('white', 'black')),
        (T.TERMINAL_BLACK_ON_WHITE, ('black', 'white'), ('black', 'white')),
        (T.TERMINAL_WHITE_ON_BLACK, ('white', 'black'), ('white', 'black'))])
    def test_the_colours_of_a_terminal_opened_now(self, own_settings, chosen, in_light, in_dark):
        settings.save(12, chosen)
        assert theme.terminal_colors() == in_light
        theme.apply(T.THEME_DARK)
        assert theme.terminal_colors() == in_dark


class TestApply:
    def test_light_on_a_light_desktop_touches_nothing(self, changes):
        before = QPalette(_app.palette())
        style = _app.style().objectName()
        theme.apply(T.THEME_LIGHT)
        assert _app.palette() == before and _app.style().objectName() == style
        assert not theme._state["own_palette"] and not theme._state["scheme_asked"]
        assert not theme.is_dark() and changes == []

    def test_dark(self, changes):
        theme.apply(T.THEME_DARK)
        assert theme.is_dark() and changes == [True]
        palette = _app.palette()
        dark = T.PALETTES[T.THEME_DARK]
        assert _window() == dark['window']
        assert palette.color(QPalette.ColorRole.Base).name() == dark['base']
        assert palette.color(QPalette.ColorRole.Text).name() == dark['text']
        assert palette.color(QPalette.ColorRole.ButtonText).name() == dark['button_text']
        assert palette.color(QPalette.ColorRole.Link).name() == dark['link']
        assert (palette.color(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text).name()
                == dark['disabled_text'])

    def test_once_per_change(self, changes):
        theme.apply(T.THEME_DARK)
        theme.apply(T.THEME_DARK)
        assert changes == [True]

    @pytest.mark.parametrize('back', [T.THEME_LIGHT, T.THEME_SYSTEM])
    def test_back_to_the_look_of_before(self, changes, back):
        before = QPalette(_app.palette())
        theme.apply(T.THEME_DARK)
        theme.apply(back)
        assert _app.palette() == before
        assert not theme._state["own_palette"] and not theme._state["scheme_asked"]
        assert changes == [True, False]

    def test_the_theme_of_the_settings_by_default(self, own_settings):
        settings.set_theme(T.THEME_DARK)
        theme.apply()
        assert theme.is_dark()

    def test_a_value_that_is_no_theme_is_the_default(self):
        theme.apply(T.THEME_DARK)
        theme.apply('black')
        assert not theme.is_dark()

    def test_every_colour_of_the_palette_table_is_set(self):
        for name in T.THEMES[:2]:
            palette = theme.palette_of(name)
            for key, value in T.PALETTES[name].items():
                disabled = key.startswith('disabled_')
                role = theme._ROLES[key.removeprefix('disabled_')]
                group = QPalette.ColorGroup.Disabled if disabled else QPalette.ColorGroup.Active
                assert palette.color(group, role) == QColor(value), (name, key)

    def test_the_dark_palette_is_readable(self):
        dark = T.PALETTES[T.THEME_DARK]
        for text, background in [('window_text', 'window'), ('text', 'base'), ('text', 'alternate_base'),
                                 ('button_text', 'button'), ('highlighted_text', 'highlight'),
                                 ('tooltip_text', 'tooltip_base'), ('link', 'base'), ('link_visited', 'base')]:
            assert T.contrast(dark[text], dark[background]) >= 4.5, (text, background)

    def test_the_desktop_changing_its_colours_is_heard(self, changes):
        """Under *Same as the desktop* the palette changes without apply(): the main window
        passes its palette change events on."""
        theme.apply(T.THEME_SYSTEM)
        _app.setPalette(theme.palette_of(T.THEME_DARK))                 # what a desktop going dark does
        try:
            theme.palette_changed()
            theme.palette_changed()
            assert changes == [True] and theme.is_dark()
        finally:
            _app.setPalette(QPalette())
        theme.palette_changed()
        assert changes == [True, False]

    def test_installed_at_the_start(self, own_settings, changes):
        settings.set_theme(T.THEME_DARK)
        theme.install(_app)
        assert theme.is_dark()
        settings.set_theme(T.THEME_LIGHT)                               # the Settings dialog, later
        assert not theme.is_dark()
        settings.set_theme(T.THEME_SYSTEM)
        assert changes == [True, False]


class TestSettingsDialog:
    def _combo(self, dialog, data) -> QComboBox:
        return next(combo for combo in dialog.findChildren(QComboBox) if combo.findData(data) >= 0)

    def test_offers_the_three_themes_and_the_three_terminal_colours(self, own_settings):
        dialog = SettingsDialog()
        themes = self._combo(dialog, T.THEME_SYSTEM)
        assert [themes.itemData(i) for i in range(themes.count())] == list(T.THEMES)
        assert themes.currentData() == T.THEME_LIGHT
        colours = self._combo(dialog, T.TERMINAL_THEME)
        assert {colours.itemData(i) for i in range(colours.count())} == set(T.TERMINAL_SCHEMES)
        assert colours.currentData() == T.TERMINAL_THEME

    def test_shows_what_is_stored(self, own_settings):
        _an_account_with(own_settings, '[interface]\ntheme = system\n[terminal]\ncolor_scheme = white_on_black\n')
        dialog = SettingsDialog()
        assert self._combo(dialog, T.THEME_SYSTEM).currentData() == T.THEME_SYSTEM
        assert self._combo(dialog, T.TERMINAL_THEME).currentData() == T.TERMINAL_WHITE_ON_BLACK

    def test_ok_applies_the_theme_at_once(self, own_settings, changes):
        settings.add_theme_listener(theme.apply)                        # what theme.install() does
        dialog = SettingsDialog()
        themes = self._combo(dialog, T.THEME_SYSTEM)
        themes.setCurrentIndex(themes.findData(T.THEME_DARK))
        dialog._save()
        assert settings.get_theme() == T.THEME_DARK and theme.is_dark() and changes == [True]
        assert _stored(own_settings).get('terminal', 'colors') == T.TERMINAL_THEME


def _span_styles(browser) -> set:
    """The ``(colour, background)`` pairs of the coloured runs of a text browser's document."""
    pairs = set()
    for style in re.findall(r'<span style="([^"]*)"', browser.toHtml()):
        colour = re.search(r'(?<![-\w])color:(#[0-9a-f]{6})', style)
        background = re.search(r'background-color:(#[0-9a-f]{6})', style)
        if colour and background:
            pairs.add((colour.group(1), background.group(1)))
    return pairs


LIGHT_PAIR = (params.instructor_text_color, params.instructor_background_color)
DARK_PAIR = (T.color(T.INSTRUCTOR_TEXT, True), T.color(T.INSTRUCTOR_BG, True))


@pytest.fixture
def lab_text():
    """A lab text of a project in instructor mode: a fragment in the default colours, one whose
    instructor() call names its own, and public text."""
    set_instructor_context(True)
    return (instructor("The answer is 10.0.0.1.") + "\n\nPublic text.\n\n"
            + instructor("A remark of its own colour.", color='#004488', background='#ddeeff'))


OWN_PAIR = ('#004488', '#ddeeff')


class TestLabTexts:
    def test_the_instructor_pair_of_the_host_in_the_light_theme(self, lab_text, monkeypatch):
        """A site may have set its own pair in params: the light theme keeps it."""
        assert theme.content_html(lab_text, show_instructor=True).count('class="instructor"') == 1
        monkeypatch.setattr(params, 'instructor_text_color', '#123456')
        monkeypatch.setattr(params, 'instructor_background_color', '#fedcba')
        html = theme.content_html(lab_text, show_instructor=True)
        assert 'color:#123456;background-color:#fedcba' in html

    def test_the_pair_of_the_theme_when_dark(self, lab_text):
        theme.apply(T.THEME_DARK)
        html = theme.content_html(lab_text, show_instructor=True)
        assert f'color:{DARK_PAIR[0]};background-color:{DARK_PAIR[1]}' in html
        assert f'color:{OWN_PAIR[0]};background-color:{OWN_PAIR[1]}' in html      # a lab's own pair is kept
        assert LIGHT_PAIR[0] not in html
        assert T.contrast(*DARK_PAIR) >= 4.5

    def test_nothing_of_the_instructor_for_a_student(self, lab_text):
        theme.apply(T.THEME_DARK)
        html = theme.content_html(lab_text)
        assert 'answer' not in html and 'Public text' in html and 'span' not in html

    def test_the_informations_tab_follows(self, lab_text):
        view = InformationsView(lab_text)
        view.set_instructor_view(True)
        assert _span_styles(view) == {LIGHT_PAIR, OWN_PAIR}
        theme.apply(T.THEME_DARK)
        assert _span_styles(view) == {DARK_PAIR, OWN_PAIR}
        theme.apply(T.THEME_LIGHT)
        assert _span_styles(view) == {LIGHT_PAIR, OWN_PAIR}

    def test_the_questions_tab_follows(self, lab_text, tmp_pub_dir):
        (Path(params.sre_projects_dir) / RUNNING / 'answers').mkdir(parents=True)
        questions = [{"title": "Gateway", "description": lab_text, "question_hash": "h1", "order": 100,
                      "question_type": 1}]
        view = QuestionsView(questions, RUNNING)
        view.set_instructor_view(True)
        view.list_widget.setCurrentRow(0)
        assert _span_styles(view.question_text) == {LIGHT_PAIR, OWN_PAIR}
        theme.apply(T.THEME_DARK)
        assert _span_styles(view.question_text) == {DARK_PAIR, OWN_PAIR}

    def test_the_texts_of_a_form_follow(self):
        set_instructor_context(True)
        description = instructor("Hint one.") + " Address: @@{a:[0-9.]+}@@"
        form = FormQuestionWidget(description, [{"name": "a", "regex": "[0-9.]+"}], {}, 12, show_instructor=True)
        assert {pair for browser in form._browsers for pair in _span_styles(browser)} == {LIGHT_PAIR}
        theme.apply(T.THEME_DARK)
        assert {pair for browser in form._browsers for pair in _span_styles(browser)} == {DARK_PAIR}


def _background(table, row, column) -> str:
    return table.item(row, column).background().color().name()


def _button_style(table, row, column) -> str:
    button = table.cellWidget(row, column)
    assert isinstance(button, QPushButton)
    return button.styleSheet()


class TestTables:
    def test_machines(self):
        view = MachinesView(RUNNING, MACHINES)
        assert [_background(view, 0, 1), _background(view, 0, 2)] == [GREEN, RED]
        assert [_background(view, 1, 1), _background(view, 1, 2), _background(view, 1, 3)] == [RED, GREEN, RED]
        assert GREEN in _button_style(view, 0, 3)
        theme.apply(T.THEME_DARK)
        green, red = T.color(T.OK_BG, True), T.color(T.FAIL_BG, True)
        assert [_background(view, 0, 1), _background(view, 0, 2)] == [green, red]
        assert [_background(view, 1, 1), _background(view, 1, 2), _background(view, 1, 3)] == [red, green, red]
        assert green in _button_style(view, 0, 3) and GREEN not in _button_style(view, 0, 3)
        assert view.item(0, 0).text() == 'm1' and view.rowCount() == len(MACHINES)
        theme.apply(T.THEME_LIGHT)
        assert [_background(view, 0, 1), _background(view, 0, 2)] == [GREEN, RED]
        assert GREEN in _button_style(view, 0, 3)

    def test_networks(self):
        view = SwitchesView(RUNNING, SWITCHES, debug_project=True)
        assert _background(view, 1, 1) == RED
        assert GREEN in _button_style(view, 0, 2) and ORANGE in _button_style(view, 1, 2)
        theme.apply(T.THEME_DARK)
        assert _background(view, 1, 1) == T.color(T.FAIL_BG, True)
        assert T.color(T.OK_BG, True) in _button_style(view, 0, 2)
        assert T.color(T.DEBUG_BG, True) in _button_style(view, 1, 2)
        theme.apply(T.THEME_LIGHT)
        assert _background(view, 1, 1) == RED and ORANGE in _button_style(view, 1, 2)

    def test_states_reserved_to_the_instructor(self):
        view = ApplyConfigView(STATES, RUNNING, admin_only_states=['final'])
        assert view._table.item(1, 0).foreground().color().name() == '#ff0000'
        theme.apply(T.THEME_DARK)
        assert view._table.item(1, 0).foreground().color().name() == T.color(T.ADMIN_ONLY, True)
        view.set_show_admin_only(False)
        view.set_show_admin_only(True)                                  # the rows drawn again while dark
        assert view._table.item(1, 0).foreground().color().name() == T.color(T.ADMIN_ONLY, True)
        theme.apply(T.THEME_LIGHT)
        assert view._table.item(1, 0).foreground().color().name() == '#ff0000'


def _cells(view) -> list:
    """Per row of the evaluation table: its texts and the background of each cell that has one."""
    table = view._table
    rows = []
    for row in range(table.rowCount()):
        items = [table.item(row, column) for column in range(table.columnCount())]
        rows.append(([item.text() if item else None for item in items],
                     [item.background().color().name()
                      if item and item.background().style() != Qt.BrushStyle.NoBrush else None
                      for item in items]))
    return rows


def _hex(colour: str) -> str:
    return QColor(colour).name()


class TestEvaluationTable:
    def _view(self) -> EvaluationView:
        view = EvaluationView([], RUNNING, 'test')
        view._populate_table(ELEMENTS, grade_parts=PARTS, mark=10.0, maximum_mark=20)
        return view

    def test_the_colours_of_before_in_the_light_theme(self):
        painted = {colour for _texts, colours in _cells(self._view()) for colour in colours if colour}
        legacy = {_hex(T.COLORS[role].light) for role in (T.GRADE_OK, T.GRADE_MEH, T.GRADE_FAIL, T.GRADE_TOTAL)}
        assert legacy <= painted
        assert painted <= {_hex(entry.light) for role, entry in T.COLORS.items() if role.startswith('grade_')}

    def test_dark_and_back_keep_the_table(self):
        view = self._view()
        light = _cells(view)
        theme.apply(T.THEME_DARK)
        dark = _cells(view)
        assert [texts for texts, _ in dark] == [texts for texts, _ in light]    # the mark row included
        to_dark = {_hex(entry.light): entry.dark for role, entry in T.COLORS.items() if role.startswith('grade_')}
        assert [colours for _, colours in dark] == [[to_dark[c] if c else None for c in colours]
                                                    for _, colours in light]
        assert any(c for _, colours in dark for c in colours)
        theme.apply(T.THEME_LIGHT)
        assert _cells(view) == light

    def test_a_table_filled_while_dark(self):
        theme.apply(T.THEME_DARK)
        painted = {colour for _texts, colours in _cells(self._view()) for colour in colours if colour}
        assert {T.color(role, True) for role in (T.GRADE_OK, T.GRADE_MEH, T.GRADE_FAIL, T.GRADE_TOTAL)} <= painted
        assert not painted & {_hex(T.COLORS[role].light) for role in (T.GRADE_OK, T.GRADE_MEH, T.GRADE_FAIL)}

    def test_the_text_of_a_dark_cell_is_readable(self):
        text = T.PALETTES[T.THEME_DARK]['text']
        for role in (T.GRADE_OK, T.GRADE_MEH, T.GRADE_FAIL, T.GRADE_TOTAL, T.GRADE_ZEBRA, T.OK_BG, T.FAIL_BG,
                     T.DEBUG_BG):
            assert T.contrast(text, T.color(role, True)) >= 4.5, role


OWN_NETWORK = 'net_of_the_theme_tests'
SCHEMA_MACHINES = [{**machine, "interfaces": [{"network": OWN_NETWORK, "interface_name": "eth0"}]} for machine in MACHINES]


@pytest.fixture
def drawings(monkeypatch):
    """graphviz's pipe() replaced (no neato needed): the DOT source and the format of each drawing
    of SCHEMA_MACHINES.  The drawings of other machines are not counted: a view another test file
    left on screen (the main windows of the Linux-only tests) follows the theme too."""
    calls = []

    def pipe(self, format=None, **kwargs):
        if OWN_NETWORK in self.source:
            calls.append((self.source, format))
        return b"%PDF-1.7 fake" if format == "pdf" else b"<svg xmlns='http://www.w3.org/2000/svg'/>"

    monkeypatch.setattr(Graph, "pipe", pipe)
    return calls


def _is_dark_drawing(source: str) -> bool:
    return 'bgcolor=transparent' in source


class TestSchema:
    def test_the_drawing_of_before_in_the_light_theme(self, drawings):
        view = SchemaView(SCHEMA_MACHINES)
        view.show()
        (source, fmt), = drawings
        assert fmt == 'svg' and not _is_dark_drawing(source)
        assert T.color(T.SCHEMA_LINE, True) not in source

    def test_drawn_again_for_the_theme(self, drawings):
        view = SchemaView(SCHEMA_MACHINES)
        view.show()
        theme.apply(T.THEME_DARK)
        assert len(drawings) == 2 and _is_dark_drawing(drawings[1][0])
        assert T.color(T.SCHEMA_LINE, True) in drawings[1][0]
        view._on_order_reverse()                                        # any redraw while dark
        assert _is_dark_drawing(drawings[2][0])
        theme.apply(T.THEME_LIGHT)
        assert len(drawings) == 4 and not _is_dark_drawing(drawings[3][0])

    def test_a_view_that_is_not_on_screen_waits_to_be_shown(self, drawings):
        """A drawing is a run of graphviz: the tab of another project, or of a project closed
        since, is not drawn again at every change of the theme."""
        view = SchemaView(SCHEMA_MACHINES)
        theme.apply(T.THEME_DARK)
        assert len(drawings) == 1                                       # not on screen: nothing yet
        view.show()
        assert len(drawings) == 2 and _is_dark_drawing(drawings[1][0])
        view.hide()
        theme.apply(T.THEME_LIGHT)
        theme.apply(T.THEME_DARK)
        view.show()
        assert len(drawings) == 2                                       # the drawing it has is the right one
        view.hide()
        theme.apply(T.THEME_LIGHT)
        assert len(drawings) == 2
        view.show()
        assert len(drawings) == 3 and not _is_dark_drawing(drawings[2][0])
        view.show()
        assert len(drawings) == 3

    def test_a_pdf_is_never_dark(self, drawings):
        view = SchemaView(SCHEMA_MACHINES)
        view.show()
        theme.apply(T.THEME_DARK)
        assert view.render_pdf().startswith(b'%PDF')
        source, fmt = drawings[-1]
        assert fmt == 'pdf' and not _is_dark_drawing(source)
        assert T.color(T.SCHEMA_LINE, True) not in source

    def test_the_full_schema_of_a_debug_project(self, drawings):
        view = SchemaView(SCHEMA_MACHINES, include_hidden=True)
        view.show()
        theme.apply(T.THEME_DARK)
        assert len(drawings) == 2 and view is not None
        assert T.color(T.SCHEMA_HIDDEN, True) in drawings[-1][0] and 'probe' in drawings[-1][0]


def _strokes(icon, size=22) -> set:
    """The colours (without alpha) of the opaque pixels of an icon."""
    image = icon.pixmap(size, size).toImage().convertToFormat(QImage.Format.Format_ARGB32)
    colours = set()
    for x in range(image.width()):
        for y in range(image.height()):
            pixel = image.pixelColor(x, y)
            if pixel.alpha() == 255:
                colours.add(pixel.name())
    return colours


@LINUX_ONLY
class TestMainWindow:
    def test_the_corner_icons(self):
        from sysreseval import main_window
        assert _strokes(main_window._make_icon(main_window._SETTINGS_ICON_SVG)) == {'#555555'}
        theme.apply(T.THEME_DARK)
        assert _strokes(main_window._make_icon(main_window._SETTINGS_ICON_SVG)) == {T.color(T.ICON_STROKE, True)}

    def test_the_logo(self):
        from sysreseval import main_window
        assert all(light in (GRAPHICS / 'sysreseval.svg').read_text() for light in T.LOGO_DARK)
        widget = main_window._LogoWidget(str(GRAPHICS / 'sysreseval.svg'), follow_theme=True)
        loaded = []
        widget._renderer.load = lambda source: loaded.append(source) or True
        theme.apply(T.THEME_DARK)
        theme.apply(T.THEME_LIGHT)
        dark, light = loaded
        assert all(colour.encode() in bytes(dark) for colour in T.LOGO_DARK.values())
        assert not any(colour.encode() in bytes(dark) for colour in T.LOGO_DARK)
        assert light == str(GRAPHICS / 'sysreseval.svg')

    def test_a_drawing_that_does_not_follow(self):
        from sysreseval import main_window
        widget = main_window._LogoWidget(str(GRAPHICS / 'Thats_all_folks.svg'))
        loaded = []
        widget._renderer.load = lambda source: loaded.append(source) or True
        theme.apply(T.THEME_DARK)
        assert loaded == []

    def test_the_titles_of_the_terminals_tab(self):
        from sysreseval.view import terminals_view
        view = terminals_view.TerminalsView(RUNNING, MACHINES, debug_project=True)
        colour = {view.tabText(i): view.tabBar().tabTextColor(i) for i in range(view.count())}
        assert colour['probe'] == QColor('red') and colour['m2'] == QColor('orange')
        theme.apply(T.THEME_DARK)
        colour = {view.tabText(i): view.tabBar().tabTextColor(i).name() for i in range(view.count())}
        assert colour['probe'] == T.color(T.HIDDEN, True) and colour['m2'] == T.color(T.CLOSED, True)
        assert colour['m1'] not in (T.color(T.HIDDEN, True), T.color(T.CLOSED, True))

    def test_a_terminal_opened_in_the_dark_theme(self, own_settings, monkeypatch):
        from sysreseval.view import terminals_view
        started = []
        widget = terminals_view.TerminalWidget(RUNNING, 'm1')
        monkeypatch.setattr(widget._process, 'start', lambda program, args: started.append(args))
        monkeypatch.setattr(terminals_view.QTimer, 'singleShot', lambda *a: None)
        theme.apply(T.THEME_DARK)
        widget.show()
        _app.processEvents()
        args = started[0]
        assert args[args.index('-fg') + 1] == 'white' and args[args.index('-bg') + 1] == 'black'
