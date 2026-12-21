"""The theme of the GUI: light, dark, or the colour scheme of the desktop (Settings → Interface →
Theme; ``[interface] theme`` of ``~/.config/sysreseval``, ``params.interface_theme`` = light by
default).

The light theme on a light desktop changes nothing of the application: the palette, the style and
the colours are those it always had.  In any other case the desktop is asked for the colour scheme
(``QStyleHints.setColorScheme``, Qt 6.8 and later: title bars, native controls), and when the
palette does not follow (no such call, or a platform without a palette of that scheme) the one of
``SRE.theme_colors.PALETTES`` is set.  ``system`` takes both back and follows the desktop.

Whether the interface is dark (``is_dark()``) is read from the palette, the lightness of its
window colour, never from the setting: a dark desktop followed by ``system`` is dark.

The views paint some colours of their own (cells, buttons, coloured texts, the schema, the
instructor fragments, the icons of the corner buttons): they ask ``color(role)`` for a role of
``SRE.theme_colors`` and redraw on ``notifier.changed``, emitted when the interface goes from
light to dark or back (another theme chosen, or the desktop changing its own under ``system``:
the main window passes its palette change events to ``palette_changed()``).
"""
from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QColor, QGuiApplication, QPalette
from PySide6.QtWidgets import QApplication

from SRE import theme_colors
from SRE.instructor_text import markdown_to_html
from sysreseval import settings

# the lightness (0-255) of the window colour under which the interface counts as dark
DARK_BELOW = 128

_ROLES = {
    "window": QPalette.ColorRole.Window, "window_text": QPalette.ColorRole.WindowText,
    "base": QPalette.ColorRole.Base, "alternate_base": QPalette.ColorRole.AlternateBase,
    "text": QPalette.ColorRole.Text, "button": QPalette.ColorRole.Button,
    "button_text": QPalette.ColorRole.ButtonText, "bright_text": QPalette.ColorRole.BrightText,
    "highlight": QPalette.ColorRole.Highlight, "highlighted_text": QPalette.ColorRole.HighlightedText,
    "link": QPalette.ColorRole.Link, "link_visited": QPalette.ColorRole.LinkVisited,
    "tooltip_base": QPalette.ColorRole.ToolTipBase, "tooltip_text": QPalette.ColorRole.ToolTipText,
    "placeholder_text": QPalette.ColorRole.PlaceholderText,
    "light": QPalette.ColorRole.Light, "midlight": QPalette.ColorRole.Midlight, "mid": QPalette.ColorRole.Mid,
    "dark": QPalette.ColorRole.Dark, "shadow": QPalette.ColorRole.Shadow,
}
_DISABLED = "disabled_"
_SCHEMES = {theme_colors.THEME_LIGHT: Qt.ColorScheme.Light, theme_colors.THEME_DARK: Qt.ColorScheme.Dark}


class _Notifier(QObject):
    """``changed``: the interface is now drawn dark, or light again."""
    changed = Signal()


notifier = _Notifier()
# scheme_asked / own_palette: what apply() did, to take back; dark: is_dark() as the views last
# heard it; applying: apply() is at work (the palette goes through the desktop's on its way)
_state = {"scheme_asked": False, "own_palette": False, "dark": None, "applying": False}


def palette_of(theme: str) -> QPalette:
    """The palette of ``SRE.theme_colors.PALETTES`` for *theme* (light or dark)."""
    palette = QPalette()
    for name, value in theme_colors.PALETTES[theme].items():
        if name.startswith(_DISABLED):
            palette.setColor(QPalette.ColorGroup.Disabled, _ROLES[name[len(_DISABLED):]], QColor(value))
        else:
            palette.setColor(_ROLES[name], QColor(value))
    accent = getattr(QPalette.ColorRole, "Accent", None)        # Qt 6.6 and later
    if accent is not None:
        palette.setColor(accent, QColor(theme_colors.PALETTES[theme]["highlight"]))
    return palette


def _palette_is_dark(palette: QPalette) -> bool:
    return palette.color(QPalette.ColorRole.Window).lightness() < DARK_BELOW


def is_dark() -> bool:
    """Whether the interface is drawn dark now."""
    return _palette_is_dark(QGuiApplication.palette())


def _notify():
    dark = is_dark()
    if dark != _state["dark"]:
        _state["dark"] = dark
        notifier.changed.emit()


def apply(theme: str | None = None):
    """Draw the interface in *theme* (the one of the settings by default)."""
    theme = theme_colors.check_theme(settings.get_theme() if theme is None else theme)
    hints = QGuiApplication.styleHints()
    _state["applying"] = True
    try:
        # back to what the desktop gives ...
        if _state["own_palette"]:
            QApplication.setPalette(QPalette())
            _state["own_palette"] = False
        if _state["scheme_asked"]:
            hints.unsetColorScheme()
            _state["scheme_asked"] = False
        # ... which is the theme asked for, or is made so
        if theme in _SCHEMES:
            want_dark = theme == theme_colors.THEME_DARK
            if is_dark() != want_dark and hasattr(hints, "setColorScheme"):
                hints.setColorScheme(_SCHEMES[theme])
                _state["scheme_asked"] = True
            if is_dark() != want_dark:
                QApplication.setPalette(palette_of(theme))
                _state["own_palette"] = True
    finally:
        _state["applying"] = False
    _notify()


def palette_changed():
    """The palette of the application may have changed without ``apply()``: the desktop changed
    its colour scheme.  Called by the main window for its palette change events."""
    if not _state["applying"]:
        _notify()


def _scheme_changed(*_):
    # the signal comes before the palette of the new scheme is set
    QTimer.singleShot(0, palette_changed)


def install(app):
    """Called once at the start of the application: the theme of the settings now, the one chosen
    later in the Settings dialog, and the changes of the desktop."""
    _state["dark"] = is_dark()
    scheme_changed = getattr(app.styleHints(), "colorSchemeChanged", None)     # Qt 6.5 and later
    if scheme_changed is not None:
        scheme_changed.connect(_scheme_changed)
    apply()
    settings.add_theme_listener(apply)


# -- what the views ask ---------------------------------------------------------------------------

def color_name(role: str) -> str:
    """The colour of a role of ``SRE.theme_colors`` in the theme drawn now, as text (a style sheet)."""
    return theme_colors.color(role, is_dark())


def color(role: str) -> QColor:
    """The colour of a role of ``SRE.theme_colors`` in the theme drawn now."""
    return QColor(color_name(role))


def background_style(role: str) -> str:
    """The style sheet of a button drawn on the colour of *role* (its text is the palette's)."""
    return f"background-color: {color_name(role)};"


def terminal_colors() -> tuple[str, str]:
    """``(foreground, background)`` of a terminal opened now (``xterm -fg -bg``): the scheme of the
    settings, or the one that fits the theme drawn."""
    scheme = theme_colors.terminal_scheme(settings.get_terminal_colors(), is_dark())
    return ("white", "black") if scheme == theme_colors.TERMINAL_WHITE_ON_BLACK else ("black", "white")


def content_html(text: str, show_instructor: bool = False, hints: int | None = 0) -> str:
    """The HTML of a lab text (``markdown_to_html``) for a view, with the hints of a level up to
    *hints* (``None``: every one; 0: none): the instructor fragments and the hints that name no
    colour in the pairs of the dark theme when the interface is dark, in the pairs of the host
    (``params.instructor_*_color``, ``params.hint_*_color``) otherwise."""
    if is_dark():
        return markdown_to_html(text, show_instructor=show_instructor,
                                color=theme_colors.color(theme_colors.INSTRUCTOR_TEXT, True),
                                background=theme_colors.color(theme_colors.INSTRUCTOR_BG, True),
                                hints=hints,
                                hint_color=theme_colors.color(theme_colors.HINT_TEXT, True),
                                hint_background=theme_colors.color(theme_colors.HINT_BG, True))
    return markdown_to_html(text, show_instructor=show_instructor, hints=hints)
