"""The colours of the light and the dark theme of both front-ends, free of any Qt.

The Qt GUI (``sysreseval.theme``) reads every colour it paints from :data:`COLORS` and the
palette it sets from :data:`PALETTES`; the schema builder (``SRE.schema_graph``) takes its dark
colours from here; the web front-end, which imports nothing from ``SRE``, holds the same values
in the variables of ``web/static/css/sre.css`` (light) and ``sre-dark.css`` (dark), kept equal by
``tests/test_theme_colors.py`` for every entry that names its variable (``css``).

The light value of an entry is the colour of before the themes: the light theme is the look the
two front-ends always had.  Where the GUI and the web site never had the same light colour (the
red of a hidden machine, the orange of a closed one) the entry is the GUI's and names no
variable.
"""
import os
import re
from dataclasses import dataclass

from . import params
from .evaluation_table import (GRADE_FAIL_COLOR, GRADE_MEH_COLOR, GRADE_OK_COLOR, ROLE_FAIL, ROLE_MEH, ROLE_OK,
                               ROLE_SEPARATOR, ROLE_TOTAL, ROLE_ZEBRA, SEPARATOR_COLOR, TOTAL_COLOR, ZEBRA_COLOR)

THEME_LIGHT = "light"
THEME_DARK = "dark"
THEME_SYSTEM = "system"         # the colour scheme of the desktop (GUI) or of the browser (web)
THEMES = (THEME_LIGHT, THEME_DARK, THEME_SYSTEM)

# what the terminals are drawn with: one of the two schemes, or the one that fits the theme
TERMINAL_THEME = "theme"
TERMINAL_BLACK_ON_WHITE = "black_on_white"
TERMINAL_WHITE_ON_BLACK = "white_on_black"
TERMINAL_SCHEMES = (TERMINAL_THEME, TERMINAL_BLACK_ON_WHITE, TERMINAL_WHITE_ON_BLACK)


@dataclass(frozen=True)
class ThemeColor:
    light: str
    dark: str
    css: str | None = None      # the variable of the style sheets holding the same two values

    def of(self, dark: bool) -> str:
        return self.dark if dark else self.light


# Roles
TEXT = "text"                           # the text of the views
PANE = "pane"                           # what the views are drawn on
OK_BG = "ok_bg"                         # the green cells and Connect buttons
FAIL_BG = "fail_bg"                     # the red cells
DEBUG_BG = "debug_bg"                   # the orange Connect button of a debug project
HIDDEN = "hidden"                       # the hidden machines of a debug project
CLOSED = "closed"                       # the devices closed to the students
ERROR = "error"                         # an error text, the border of an invalid field
ADMIN_ONLY = "admin_only"               # the states reserved to the instructor
_GRADE = "grade_"                       # the evaluation table: the role of a cell after it (grade_role())
GRADE_OK = _GRADE + ROLE_OK
GRADE_MEH = _GRADE + ROLE_MEH
GRADE_FAIL = _GRADE + ROLE_FAIL
GRADE_TOTAL = _GRADE + ROLE_TOTAL
GRADE_ZEBRA = _GRADE + ROLE_ZEBRA
GRADE_SEPARATOR = _GRADE + ROLE_SEPARATOR
INSTRUCTOR_TEXT = "instructor_text"     # the instructor() fragments that name no colour
INSTRUCTOR_BG = "instructor_bg"
HINT_TEXT = "hint_text"                 # the hint() fragments that name no colour
HINT_BG = "hint_bg"
ICON_STROKE = "icon_stroke"             # the corner buttons of the main window
SCHEMA_LINE = "schema_line"             # the schema: links, outlines, labels drawn on the page
SCHEMA_HIDDEN = "schema_hidden"         # the schema: hidden machines of the Full Schema
FIND_MATCH_BG = "find_match_bg"         # Edit → Find of the GUI: every match of the text searched
FIND_CURRENT_BG = "find_current_bg"     # ... and the current one

COLORS = {
    TEXT: ThemeColor("#000000", "#e6e6e6"),
    PANE: ThemeColor("#ffffff", "#1f2226"),
    OK_BG: ThemeColor("#c8f0c8", "#1d5a31", css="--ok-bg"),
    FAIL_BG: ThemeColor("#f0c8c8", "#6b2a2a", css="--fail-bg"),
    DEBUG_BG: ThemeColor("#ffd9a0", "#6a4710", css="--debug-bg"),
    HIDDEN: ThemeColor("red", "#ff7b72"),
    CLOSED: ThemeColor("orange", "#f0a040"),
    ERROR: ThemeColor("red", "#ff7b72"),
    ADMIN_ONLY: ThemeColor("red", "#ff7b72"),
    GRADE_OK: ThemeColor(GRADE_OK_COLOR, "#1f6335", css="--grade-ok-bg"),
    GRADE_MEH: ThemeColor(GRADE_MEH_COLOR, "#5e5310", css="--grade-meh-bg"),
    GRADE_FAIL: ThemeColor(GRADE_FAIL_COLOR, "#752c2c", css="--grade-fail-bg"),
    GRADE_TOTAL: ThemeColor(TOTAL_COLOR, "#2a3f5c", css="--grade-total-bg"),
    GRADE_ZEBRA: ThemeColor(ZEBRA_COLOR, "#2c3036", css="--grade-zebra-bg"),
    GRADE_SEPARATOR: ThemeColor(SEPARATOR_COLOR, "#c8c8c8", css="--grade-separator"),
    INSTRUCTOR_TEXT: ThemeColor(params.instructor_text_color, "#ffb4bc", css="--instructor-text"),
    INSTRUCTOR_BG: ThemeColor(params.instructor_background_color, "#4d2027", css="--instructor-text-bg"),
    HINT_TEXT: ThemeColor(params.hint_text_color, "#a6e3b0", css="--hint-text"),
    HINT_BG: ThemeColor(params.hint_background_color, "#173d22", css="--hint-text-bg"),
    ICON_STROKE: ThemeColor("#555", "#c8c8c8"),
    SCHEMA_LINE: ThemeColor("black", "#c8c8c8"),
    SCHEMA_HIDDEN: ThemeColor("red", "#ff7b72"),
    FIND_MATCH_BG: ThemeColor("#fff2a8", "#5c4d00"),
    FIND_CURRENT_BG: ThemeColor("#ff9632", "#9a4a00"),
}

# the backgrounds TEXT is drawn on, and the coloured texts drawn on PANE: what must stay readable
TINTS = (OK_BG, FAIL_BG, DEBUG_BG, GRADE_OK, GRADE_MEH, GRADE_FAIL, GRADE_TOTAL, GRADE_ZEBRA,
         FIND_MATCH_BG, FIND_CURRENT_BG)
COLOURED_TEXTS = (HIDDEN, CLOSED, ERROR, ADMIN_ONLY)

# The colours of the QPalette roles (active group; "disabled_*" for the disabled group) the GUI
# sets when the platform gives no palette of the theme asked for: the light one is Fusion's.
PALETTES = {
    THEME_LIGHT: {
        "window": "#efefef", "window_text": "#000000", "base": "#ffffff", "alternate_base": "#f7f7f7",
        "text": "#000000", "button": "#efefef", "button_text": "#000000", "bright_text": "#ffffff",
        "highlight": "#308cc6", "highlighted_text": "#ffffff", "link": "#0000ff", "link_visited": "#ff00ff",
        "tooltip_base": "#ffffdc", "tooltip_text": "#000000", "placeholder_text": "#808080",
        "light": "#ffffff", "midlight": "#cacaca", "mid": "#b8b8b8", "dark": "#9f9f9f", "shadow": "#767676",
        "disabled_text": "#bebebe", "disabled_window_text": "#bebebe", "disabled_button_text": "#bebebe",
    },
    THEME_DARK: {
        "window": "#2b2e33", "window_text": COLORS[TEXT].dark, "base": COLORS[PANE].dark,
        "alternate_base": "#272a2f", "text": COLORS[TEXT].dark, "button": "#3a3f46",
        "button_text": COLORS[TEXT].dark, "bright_text": "#ffffff",
        "highlight": "#2f65a7", "highlighted_text": "#ffffff", "link": "#6aa9f0", "link_visited": "#b89af5",
        "tooltip_base": "#3a3f46", "tooltip_text": COLORS[TEXT].dark, "placeholder_text": "#9299a1",
        "light": "#4b5159", "midlight": "#3f444b", "mid": "#25282c", "dark": "#17191c", "shadow": "#000000",
        "disabled_text": "#7d838a", "disabled_window_text": "#7d838a", "disabled_button_text": "#7d838a",
    },
}

# The large logo (graphics/sysreseval.svg: the page of a GUI or of a Projects page without
# project) draws its screen frame and its title in two dark blues, lost on a dark page: the
# colours they take there.  web/static/img/sysreseval-dark.svg is dark_logo() of the logo, as a
# file since the web site ships no SRE module.
LOGO_DARK = {"#34495e": "#8fa3b5", "#2c3e50": "#dfe6ec"}

# The icons of the schema (graphics/machine.svg, machine-forbidden.svg, switch.svg, cloud.svg) are
# light grey shapes with a black outline, and the name of a node is written across the bottom of
# its icon and beyond it: in the dark theme the name is light like every text on the page, so the
# icon is drawn dark with a light outline.  The file of the dark icon is dark_icon() of the icon,
# beside it under the name dark_icon_file() gives (DARK_ICON_SUFFIX): a file, since graphviz and
# the browsers take the icons by path.  An icon without such a file is drawn as it is.
ICON_DARK = {
    "#cfd8dc": "#37424a",       # the body of a machine or a switch
    "#eceff1": "#37424a",       # the cloud
    "#b0bec5": "#56646e",       # slots, ports, LEDs
    "#000": COLORS[SCHEMA_LINE].dark,   # the outline
    "#e53935": "#ff7b72",       # the sign of a machine without connection ...
    "#455a64": "#cfd8dc",       # ... and its figure, dark on the light body
    "#607d8b": "#b0bec5",
}
DARK_ICON_SUFFIX = "-dark.svg"
_HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b")

# The X11 colour names of this module and of the constants it reads, for luminance().
_NAMED = {"black": "#000000", "white": "#ffffff", "red": "#ff0000", "orange": "#ffa500"}


def color(role: str, dark: bool = False) -> str:
    """The colour of *role* in the dark or the light theme."""
    return COLORS[role].of(dark)


def grade_role(cell_role: str) -> str:
    """The role of this table for the role of a cell of the evaluation table
    (``evaluation_table.Cell.role``)."""
    return _GRADE + cell_role


def check_theme(value, default: str = params.interface_theme) -> str:
    """*value* when it names a theme, else *default*."""
    return value if value in THEMES else default


def terminal_scheme(setting: str, dark: bool) -> str:
    """The scheme the terminals are drawn with for the colour setting *setting* (one of
    :data:`TERMINAL_SCHEMES`, anything else counting as the theme's): its own, or the one that
    fits the theme."""
    if setting in (TERMINAL_BLACK_ON_WHITE, TERMINAL_WHITE_ON_BLACK):
        return setting
    return TERMINAL_WHITE_ON_BLACK if dark else TERMINAL_BLACK_ON_WHITE


def _recoloured(svg: str, table: dict) -> str:
    """*svg* with every ``#rgb`` / ``#rrggbb`` colour that is a key of *table* replaced by its
    value, in one pass (a value that is also a key is not replaced again)."""
    return _HEX_COLOR_RE.sub(lambda m: table.get(m.group().lower(), m.group()), svg)


def dark_logo(svg: str) -> str:
    """The text of the SVG logo *svg* as the dark theme draws it (:data:`LOGO_DARK`)."""
    return _recoloured(svg, LOGO_DARK)


def dark_icon(svg: str) -> str:
    """The text of a schema icon *svg* as the dark theme draws it (:data:`ICON_DARK`)."""
    return _recoloured(svg, ICON_DARK)


def dark_icon_name(path: str) -> str:
    """The name of the file holding the dark variant of the SVG icon file *path*."""
    return path.removesuffix(".svg") + DARK_ICON_SUFFIX


def dark_icon_file(path: str) -> str:
    """The file of the dark variant of the SVG icon file *path*, *path* itself without one."""
    dark = dark_icon_name(path)
    return dark if path.endswith(".svg") and os.path.isfile(dark) else path


def rgb(value: str) -> tuple[int, int, int]:
    """The red, green and blue (0-255) of ``#rgb``, ``#rrggbb`` or a colour name this module
    uses; ``ValueError`` otherwise."""
    value = _NAMED.get(value, value)
    if not value.startswith("#") or len(value) not in (4, 7):
        raise ValueError(f"not a colour of the themes: {value!r}")
    digits = value[1:]
    if len(digits) == 3:
        digits = "".join(2 * d for d in digits)
    return int(digits[0:2], 16), int(digits[2:4], 16), int(digits[4:6], 16)


def luminance(value: str) -> float:
    """The relative luminance of a colour (WCAG 2)."""
    def channel(c: int) -> float:
        c = c / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (channel(c) for c in rgb(value))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(foreground: str, background: str) -> float:
    """The contrast ratio of two colours (WCAG 2): 1 to 21, 4.5 for a readable text."""
    lighter, darker = sorted((luminance(foreground), luminance(background)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)
