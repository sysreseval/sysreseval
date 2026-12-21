"""SRE.theme_colors: the colours of the light and the dark theme of both front-ends.

The light value of every entry is the colour of before the themes (the light theme changes
nothing), every text stays readable in the dark theme, and the style sheets of the web front-end,
which imports nothing from SRE, hold the same values in their variables.
"""
import ast
import re
from pathlib import Path

import pytest

from SRE import evaluation_table, params, schema_graph
from SRE import theme_colors as T

ROOT = Path(__file__).parent.parent
READABLE = 4.5          # the contrast ratio of a readable text (WCAG 2, level AA)
HEX = re.compile(r'#[0-9a-f]{6}')


class TestTable:
    def test_qt_free(self):
        tree = ast.parse(Path(T.__file__).read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or '')
        assert not {m for m in imported if m.split('.')[0] in ('PySide6', 'sysreseval', 'sreweb', 'Kathara')}

    def test_every_role_has_a_colour_in_both_themes(self):
        roles = {value for name, value in vars(T).items()       # the role names of the module, not what it imports
                 if name.isupper() and isinstance(value, str)
                 and not name.startswith(('_', 'THEME_', 'TERMINAL_', 'ROLE_'))
                 and not name.endswith(('_COLOR', '_SUFFIX'))}
        assert roles == set(T.COLORS)
        for role, entry in T.COLORS.items():
            assert T.rgb(entry.light) and T.rgb(entry.dark), role
            assert HEX.fullmatch(entry.dark), role
            assert T.color(role) == T.color(role, False) == entry.light and T.color(role, True) == entry.dark
        assert set(T.TINTS) | set(T.COLOURED_TEXTS) <= set(T.COLORS)

    def test_the_light_theme_is_the_look_of_before_the_themes(self):
        """The literals the GUI painted with, and the constants of the shared modules."""
        light = {role: entry.light for role, entry in T.COLORS.items()}
        assert light == {
            'text': '#000000', 'pane': '#ffffff',
            'ok_bg': '#c8f0c8', 'fail_bg': '#f0c8c8', 'debug_bg': '#ffd9a0',
            'hidden': 'red', 'closed': 'orange', 'error': 'red', 'admin_only': 'red',
            'grade_ok': '#a8f0a8', 'grade_meh': '#f0e8a8', 'grade_fail': '#f0a8a8',
            'grade_total': '#dde8f5', 'grade_zebra': '#f0f0f0', 'grade_separator': '#000000',
            # the pair of the host (#b00020 on #ffe3e3 unless the site chose another one)
            'instructor_text': params.instructor_text_color, 'instructor_bg': params.instructor_background_color,
            # the hints a student took: the pair of the host too (#0b5d1e on #e2f4e5)
            'hint_text': params.hint_text_color, 'hint_bg': params.hint_background_color,
            'icon_stroke': '#555', 'schema_line': 'black', 'schema_hidden': 'red',
            # the search of the GUI came with the themes: its two highlights have no look of before
            'find_match_bg': '#fff2a8', 'find_current_bg': '#ff9632',
        }
        assert light['schema_hidden'] == schema_graph.HIDDEN_COLOR

    def test_one_grade_colour_per_role_of_the_evaluation_table(self):
        for colour, role in evaluation_table.ROLE_OF_COLOR.items():
            assert T.COLORS['grade_' + role].light == colour
        assert {r for r in T.COLORS if r.startswith('grade_')} == {
            'grade_' + role for role in evaluation_table.ROLE_OF_COLOR.values()}

    def test_the_dark_colours_differ_from_the_light_ones(self):
        for role, entry in T.COLORS.items():
            assert T.rgb(entry.dark) != T.rgb(entry.light), role


class TestReadable:
    def test_contrast(self):
        assert T.contrast('#000000', '#ffffff') == pytest.approx(21.0)
        assert T.contrast('#ffffff', '#000000') == pytest.approx(21.0)
        assert T.contrast('#777777', '#777777') == pytest.approx(1.0)
        assert T.contrast('red', 'white') == pytest.approx(4.0, abs=0.01)
        assert T.rgb('#555') == (0x55, 0x55, 0x55) and T.rgb('orange') == (255, 165, 0)
        for bad in ('', 'blue', '#12', '#1234567', 'ffffff'):
            with pytest.raises(ValueError):
                T.rgb(bad)

    @pytest.mark.parametrize('dark', [False, True])
    def test_the_text_on_every_tint(self, dark):
        text = T.color(T.TEXT, dark)
        for role in T.TINTS:
            assert T.contrast(text, T.color(role, dark)) >= READABLE, role
        assert T.contrast(T.color(T.INSTRUCTOR_TEXT, dark), T.color(T.INSTRUCTOR_BG, dark)) >= READABLE

    def test_the_coloured_texts_of_the_dark_theme(self):
        """On the pane and on the window of the dark palette.  (The red and the orange of the
        light theme are those the GUI always had: not changed, whatever their contrast.)"""
        palette = T.PALETTES[T.THEME_DARK]
        for role in T.COLOURED_TEXTS + (T.SCHEMA_LINE, T.SCHEMA_HIDDEN, T.ICON_STROKE):
            for background in (T.color(T.PANE, True), palette['window'], palette['base']):
                assert T.contrast(T.color(role, True), background) >= READABLE, (role, background)
        assert T.contrast(T.color(T.GRADE_SEPARATOR, True), T.color(T.PANE, True)) >= READABLE

    def test_the_tints_of_the_dark_theme_are_dark(self):
        for role in T.TINTS + (T.PANE, T.INSTRUCTOR_BG):
            assert T.luminance(T.color(role, True)) < 0.2, role
        assert T.luminance(T.color(T.TEXT, True)) > 0.6


class TestPalettes:
    PAIRS = (('window_text', 'window'), ('text', 'base'), ('text', 'alternate_base'), ('button_text', 'button'),
             ('tooltip_text', 'tooltip_base'), ('link', 'base'), ('link', 'window'))

    def test_same_roles_in_both(self):
        assert set(T.PALETTES) == {T.THEME_LIGHT, T.THEME_DARK}
        assert set(T.PALETTES[T.THEME_LIGHT]) == set(T.PALETTES[T.THEME_DARK])
        for palette in T.PALETTES.values():
            for role, value in palette.items():
                assert HEX.fullmatch(value), role

    @pytest.mark.parametrize('theme', [T.THEME_LIGHT, T.THEME_DARK])
    def test_readable(self, theme):
        palette = T.PALETTES[theme]
        for foreground, background in self.PAIRS:
            assert T.contrast(palette[foreground], palette[background]) >= READABLE, (foreground, background)

    def test_the_dark_palette(self):
        dark, light = T.PALETTES[T.THEME_DARK], T.PALETTES[T.THEME_LIGHT]
        for role in ('window', 'base', 'alternate_base', 'button', 'tooltip_base'):
            assert T.luminance(dark[role]) < 0.1 < 0.8 < T.luminance(light[role]), role
        assert T.contrast(dark['highlighted_text'], dark['highlight']) >= READABLE
        assert T.contrast(dark['placeholder_text'], dark['base']) >= READABLE
        assert dark['base'] == T.color(T.PANE, True) and dark['text'] == T.color(T.TEXT, True)
        assert T.contrast(dark['disabled_text'], dark['base']) < T.contrast(dark['text'], dark['base'])


class TestSettings:
    def test_themes(self):
        assert T.THEMES == ('light', 'dark', 'system')
        assert params.interface_theme == 'light'            # dark on request: the decision of 2026-12-10
        for theme in T.THEMES:
            assert T.check_theme(theme) == theme
        for bad in (None, '', 'Dark', 'black', 3):
            assert T.check_theme(bad) == 'light'
        assert T.check_theme('nothing', 'system') == 'system'

    def test_the_terminals_follow_the_theme_unless_a_scheme_is_chosen(self):
        assert T.TERMINAL_SCHEMES == ('theme', 'black_on_white', 'white_on_black')
        assert params.terminal_color_scheme == 'theme'
        assert T.terminal_scheme('theme', dark=False) == 'black_on_white'     # the terminals of before
        assert T.terminal_scheme('theme', dark=True) == 'white_on_black'
        for dark in (False, True):
            assert T.terminal_scheme('black_on_white', dark) == 'black_on_white'
            assert T.terminal_scheme('white_on_black', dark) == 'white_on_black'
            assert T.terminal_scheme('anything', dark) == T.terminal_scheme('theme', dark)


# ---------------------------------------------------------------------------
# the style sheets of the web front-end
# ---------------------------------------------------------------------------

CSS_DIR = ROOT / 'web' / 'static' / 'css'
NOT_COLOURS = {'--content-font-size', '--font', '--mono'}
LITERAL = re.compile(r'#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(|:\s*(?:red|white|black|orange|green|blue|gr[ae]y)\b')
# The surfaces that are dark, or of one terminal scheme, in every theme: the only rules of
# sre.css that still name a colour.
ALWAYS = {
    '.terminal-box.black_on_white .xterm-wrap': '#fff',
    '.terminal-box.white_on_black .xterm-wrap': '#000',
    '#webconf-frame': '#1a2a3a',
    '.terminal-window > .webconf-slot': '#1a2a3a',
    '.pane.webconf .webconf-slot': '#1a2a3a',
    '.display-screen': '#303030',
    '.terminal-box.readonly .xterm-wrap': '#303030',
}
# The variables of before the themes: the light theme is the look the site always had.
BEFORE = {
    '--border': '#c8c8c8', '--border-light': '#e0e0e0', '--bg': '#f4f4f4', '--pane-bg': '#ffffff',
    '--bar-bg': '#e8e8e8', '--text': '#202020', '--muted': '#707070', '--accent': '#1565c0',
    '--accent-text': '#ffffff', '--danger': '#c62828', '--ok-bg': '#c8f0c8', '--ok-light-bg': '#e0f7e0',
    '--fail-bg': '#f0c8c8', '--debug-bg': '#ffd9a0', '--stripe': 'rgba(0, 0, 0, 0.05)',
    '--hidden-color': '#d00000', '--closed-color': '#e08000', '--presentation-bg': '#d1c4e9',
    '--helper-bg': '#b2dfdb', '--instructor-color': '#00796b', '--focus-bg': '#80cbc4', '--exam-bg': '#ffe082',
    '--private-bg': '#f8bbd0', '--shared-bg': '#c5e1a5',
}
# ...and the colours the rules held as literals until then, by the variable that took each one.
LITERALS_BEFORE = {
    '--raised-bg': '#fafafa', '--button-hover-bg': '#f0f0f0', '--accent-hover': '#0d47a1', '--pressed-bg': '#cfd8e3',
    '--pressed-border': '#90a4ae', '--input-bg': '#ffffff', '--admin-only-color': 'red', '--hover-bg': '#eef3fa',
    '--selected-bg': '#d6e4f7', '--backdrop': 'rgba(0, 0, 0, 0.3)', '--dialog-bg': '#ffffff',
    '--dialog-text': '#000000', '--tab-bg': '#dcdcdc', '--code-bg': '#f4f4f4', '--schema-bg': '#ffffff',
    '--terminal-tab-bg': '#ececec', '--icon-muted': '#777777', '--shadow': 'rgba(0, 0, 0, 0.3)',
    '--shadow-strong': 'rgba(0, 0, 0, 0.4)', '--private-border': '#c2185b', '--shared-border': '#7cb342',
    '--connected-dot': '#43a047', '--toast-bg': '#323232', '--toast-text': '#ffffff', '--danger-text': '#ffffff',
    '--pointer-outline': '#ffffff', '--status-ok-text': '#2e7d32', '--status-pending-text': '#b26a00',
    '--status-local-text': '#00695c', '--exam-open-bg': '#fff8e1',
}
# What the text of the pages (--text) is drawn on.
TEXT_ON = ('--bg', '--pane-bg', '--bar-bg', '--raised-bg', '--button-hover-bg', '--pressed-bg', '--input-bg',
           '--hover-bg', '--selected-bg', '--tab-bg', '--code-bg', '--ok-bg', '--ok-light-bg', '--fail-bg',
           '--debug-bg', '--presentation-bg', '--helper-bg', '--focus-bg', '--exam-bg', '--private-bg',
           '--shared-bg', '--grade-ok-bg', '--grade-meh-bg', '--grade-fail-bg', '--grade-total-bg',
           '--grade-zebra-bg', '--schema-bg', '--terminal-tab-bg', '--exam-open-bg')
PAIRS = (('--accent-text', '--accent'), ('--accent-text', '--accent-hover'), ('--danger-text', '--danger'),
         ('--toast-text', '--toast-bg'), ('--dialog-text', '--dialog-bg'),
         ('--instructor-text', '--instructor-text-bg'), ('--hint-text', '--hint-text-bg'))
COLOURED = ('--muted', '--accent', '--danger', '--hidden-color', '--closed-color', '--instructor-color',
            '--admin-only-color', '--status-ok-text', '--status-pending-text', '--status-local-text', '--icon-muted')
SURFACES = ('--bg', '--pane-bg', '--bar-bg')
INSTRUCTOR_PAIR = {'--instructor-text': '#b00020', '--instructor-text-bg': '#ffe3e3'}
HINT_PAIR = {'--hint-text': '#0b5d1e', '--hint-text-bg': '#e2f4e5'}
# The pairs a host may change in its params.py: the agent writes them inline, the sheet holds the default ones
PAIRS_OF_THE_HOST = {**INSTRUCTOR_PAIR, **HINT_PAIR}


def _sheet(name: str) -> str:
    return re.sub(r'/\*.*?\*/', '', (CSS_DIR / name).read_text(encoding='utf-8'), flags=re.DOTALL)


def _root(css: str) -> dict:
    """The declarations of the ``:root`` block of a sheet: ``{property: value}``."""
    blocks = re.findall(r':root\s*\{([^{}]*)\}', css)
    assert len(blocks) == 1, "one :root block per sheet"
    return {name.strip(): value.strip() for name, _, value in
            (line.partition(':') for line in blocks[0].split(';') if line.strip())}


def _colours(css: str) -> dict:
    return {name: value for name, value in _root(css).items()
            if name.startswith('--') and name not in NOT_COLOURS}


LIGHT, DARK = _colours(_sheet('sre.css')), _colours(_sheet('sre-dark.css'))


def _is_opaque(value: str) -> bool:
    return not value.startswith('rgba(')


class TestStyleSheets:
    def test_the_light_values_are_those_of_before_the_themes(self):
        for name, value in {**BEFORE, **LITERALS_BEFORE}.items():
            assert LIGHT[name] == value, name
        assert _root(_sheet('sre.css'))['color-scheme'] == 'light'
        # the grade colours, the instructor pair and the hint pair are those of SRE (the table
        # test below); the two displays of the logo are no colours
        assert set(LIGHT) - set(BEFORE) - set(LITERALS_BEFORE) == {
            '--grade-ok-bg', '--grade-meh-bg', '--grade-fail-bg', '--grade-total-bg', '--grade-zebra-bg',
            '--grade-separator', '--instructor-text', '--instructor-text-bg', '--hint-text', '--hint-text-bg',
            '--logo-light-display', '--logo-dark-display'}

    def test_the_dark_sheet_gives_every_colour_variable_its_dark_value_and_nothing_else(self):
        css = _sheet('sre-dark.css')
        assert re.fullmatch(r'\s*:root\s*\{[^{}]*\}\s*', css), "no rule in the dark sheet: variables only"
        assert set(DARK) == set(LIGHT)
        assert _root(css)['color-scheme'] == 'dark'
        assert set(_root(css)) == set(DARK) | {'color-scheme'}
        for name in DARK:
            if name.endswith('-display'):
                assert {LIGHT[name], DARK[name]} == {'block', 'none'}, name
            elif name != '--pointer-outline':           # white around the pointer in both themes
                assert DARK[name] != LIGHT[name], name
        assert (LIGHT['--logo-light-display'], DARK['--logo-dark-display']) == ('block', 'block')

    def test_no_rule_names_a_colour_but_the_surfaces_of_every_theme(self):
        """A colour written in a rule would not follow the theme: it goes in ``:root``, with its
        dark value in sre-dark.css."""
        css = _sheet('sre.css')
        rules = css.replace(re.search(r':root\s*\{[^{}]*\}', css).group(), '')
        found = {}
        for selector, body in re.findall(r'([^{}]+)\{([^{}]*)\}', rules):
            if LITERAL.search(body):
                found[' '.join(selector.split())] = LITERAL.search(body).group()
        assert found == ALWAYS

    def test_the_variables_of_the_table_shared_with_the_gui(self):
        named = {entry.css: entry for entry in T.COLORS.values() if entry.css}
        assert len(named) == 13         # three tints, six grade roles, the instructor pair, the hint pair
        for name, entry in named.items():
            assert DARK[name] == entry.dark, name
            if name not in PAIRS_OF_THE_HOST:
                assert LIGHT[name] == entry.light, name
        # the light pairs of the instructor fragments and of the hints are the host's (params.py,
        # which a site may change), written inline by the agent: the sheet holds the default
        # ones and no rule of the light theme reads them
        assert PAIRS_OF_THE_HOST == {name: LIGHT[name] for name in PAIRS_OF_THE_HOST}
        assert HINT_PAIR == {'--hint-text': params.hint_text_color, '--hint-text-bg': params.hint_background_color}

    def test_the_instructor_pair_of_the_theme_on_a_dark_page_only(self):
        css = _sheet('sre.css')
        pair = (r'\s*\{\s*color: var\(--instructor-text\) !important;'
                r'\s*background-color: var\(--instructor-text-bg\) !important;\s*\}')
        assert re.search(r'(?m)^html\[data-theme="dark"\] span\.instructor' + pair, css)
        assert re.search(r'@media \(prefers-color-scheme: dark\) \{\s*html\[data-theme="system"\] span\.instructor'
                         + pair + r'\s*\}', css)
        assert len(re.findall(r'span\.instructor\b', css)) == 2 and css.count('!important') >= 4
        assert len(re.findall(r'var\(--instructor-text(?:-bg)?\)', css)) == 4

    def test_the_hint_pair_of_the_theme_on_a_dark_page_only(self):
        """The hints a student took are drawn like the instructor fragments, in their own pair."""
        css = _sheet('sre.css')
        pair = (r'\s*\{\s*color: var\(--hint-text\) !important;'
                r'\s*background-color: var\(--hint-text-bg\) !important;\s*\}')
        from SRE.instructor_text import HINT_CLASS
        span = r'span\.' + re.escape(HINT_CLASS)
        assert re.search(r'(?m)^html\[data-theme="dark"\] ' + span + pair, css)
        assert re.search(r'@media \(prefers-color-scheme: dark\) \{\s*html\[data-theme="system"\] ' + span
                         + pair + r'\s*\}', css)
        assert len(re.findall(span + r'(?![\w-])', css)) == 2
        # the pages have a class `hint` of their own (small notes: the sign-in page, the legend of
        # the Watch page): the fragments of a lab have another name, and no rule paints `span.hint`
        assert HINT_CLASS != 'hint' and not re.search(r'span\.hint(?![\w-])', css)
        # the pair again for what the lab says of its hints (the Evaluation tab, the question asked
        # before a hint is taken): the variables, so both themes, and nothing forced
        block = re.search(r'(?m)^\.evaluation-hints, dialog\.hint-dialog \.hints-text \{([^}]*)\}', css).group(1)
        assert 'color: var(--hint-text);' in block and 'background: var(--hint-text-bg);' in block
        assert '!important' not in block
        assert len(re.findall(r'var\(--hint-text(?:-bg)?\)', css)) == 6
        # green on a light green, apart from the red of the instructor fragments in both themes
        for sheet in (LIGHT, DARK):
            red, green, blue = T.rgb(sheet['--hint-text'])
            assert green > red and green > blue
            assert sheet['--hint-text'] != sheet['--instructor-text']

    @pytest.mark.parametrize('theme', ['light', 'dark'])
    def test_the_text_is_readable_on_what_it_is_drawn_on(self, theme):
        sheet = DARK if theme == 'dark' else LIGHT
        for background in TEXT_ON:
            assert T.contrast(sheet['--text'], sheet[background]) >= READABLE, background
        for foreground, background in PAIRS:
            assert T.contrast(sheet[foreground], sheet[background]) >= READABLE, (foreground, background)

    def test_the_coloured_texts_of_the_dark_theme(self):
        """On the page, the panes and the bars.  (Those of the light theme are the colours the
        site always had: not changed, whatever their contrast.)"""
        for name in COLOURED:
            for surface in SURFACES:
                assert T.contrast(DARK[name], DARK[surface]) >= READABLE, (name, surface)

    def test_the_dark_surfaces_are_dark(self):
        for name in TEXT_ON + ('--dialog-bg',):
            assert T.luminance(DARK[name]) < 0.2 < T.luminance(LIGHT[name]), name
        for name, value in DARK.items():
            if not name.endswith('-display') and _is_opaque(value):
                assert HEX.fullmatch(value), name

    def test_every_variable_a_rule_reads_is_defined(self):
        css = _sheet('sre.css')
        used = set(re.findall(r'var\((--[\w-]+)', css))
        assert used - set(_root(css)) == set()
        assert set(LIGHT) - used == set(), "a colour variable no rule reads"


# ---------------------------------------------------------------------------
# the icons of the schema in the dark theme
# ---------------------------------------------------------------------------

ICONS = [params.machine_icon_svg_file, params.machine_forbidden_icon_svg_file, params.switch_icon_svg_file,
         *params.network_shape_icons.values()]
ICON_HEX = re.compile(r'#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b')


def _icon_colours(path) -> set:
    return {colour.lower() for colour in ICON_HEX.findall(Path(path).read_text(encoding='utf-8'))}


class TestDarkIcons:
    @pytest.mark.parametrize('icon', ICONS, ids=lambda path: Path(path).name)
    def test_the_dark_file_is_the_icon_recoloured(self, icon):
        """graphics/<name>-dark.svg is written from <name>.svg: an icon changed without its dark
        file fails here (write it again with theme_colors.dark_icon())."""
        dark = Path(T.dark_icon_name(icon))
        assert dark.name == Path(icon).stem + '-dark.svg' and T.dark_icon_file(icon) == str(dark)
        source = Path(icon).read_text(encoding='utf-8')
        assert dark.read_text(encoding='utf-8') == T.dark_icon(source) != source

    @pytest.mark.parametrize('icon', ICONS, ids=lambda path: Path(path).name)
    def test_every_colour_of_an_icon_is_in_the_table_or_fits_both(self, icon):
        """A colour added to an icon is either given its dark value or left on purpose."""
        kept = {'#90a4ae'}                                              # the desk of the forbidden sign
        assert _icon_colours(icon) <= set(T.ICON_DARK) | kept

    @pytest.mark.parametrize('icon', ICONS, ids=lambda path: Path(path).name)
    def test_a_name_is_readable_across_the_dark_icon(self, icon):
        """The name of a node is written in the colour of the lines (bold, 16 points: large
        text, 3:1) across the body of its icon, a hidden one in the red of the dark theme."""
        text = Path(T.dark_icon_name(icon)).read_text(encoding='utf-8')
        bodies = {T.ICON_DARK[colour] for colour in ('#cfd8dc', '#eceff1')}
        body, = bodies & {colour.lower() for colour in ICON_HEX.findall(text)}
        assert T.contrast(T.color(T.SCHEMA_LINE, True), body) >= 4.5
        assert T.contrast(T.color(T.SCHEMA_HIDDEN, True), body) >= 3
        assert T.luminance(body) < 0.1                                  # a dark body, outlined in the line colour
        assert T.ICON_DARK['#000'] == T.color(T.SCHEMA_LINE, True)

    def test_one_pass(self):
        """A dark value that is also a light colour of the table is not replaced again."""
        assert '#cfd8dc' in T.ICON_DARK and '#cfd8dc' in T.ICON_DARK.values()
        assert T.dark_icon('fill="#455a64" stroke="#000" x="#000000" y="#CFD8DC"') == (
            f'fill="#cfd8dc" stroke="{T.ICON_DARK["#000"]}" x="#000000" y="#37424a"')

    def test_a_file_without_dark_variant(self, tmp_path):
        own = tmp_path / 'antenna.svg'
        own.write_text('<svg/>')
        assert T.dark_icon_file(str(own)) == str(own)
        assert T.dark_icon_file(str(tmp_path / 'picture.png')) == str(tmp_path / 'picture.png')
