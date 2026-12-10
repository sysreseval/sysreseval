"""Persistent user settings stored in ~/.config/sysreseval (INI format)."""

import configparser
import locale
import os
from pathlib import Path

from SRE import params, theme_colors

_CONFIG_FILE = Path.home() / ".config" / "sysreseval"
_cfg = configparser.ConfigParser()

_content_font_size_listeners: list = []
_system_font_size_listeners: list = []
_language_listeners: list = []
_theme_listeners: list = []


def load():
    _cfg.read(_CONFIG_FILE)
    if not _cfg.get("interface", "language_priority", fallback="") and \
            not _cfg.get("interface", "language", fallback=""):
        if "interface" not in _cfg:
            _cfg["interface"] = {}
        _cfg["interface"]["language_priority"] = ','.join(_default_priority(_system_locale_lang()))


def get_font_size() -> int:
    return _cfg.getint("terminal", "font_size", fallback=params.terminal_font_size)


def get_terminal_colors() -> str:
    """What the terminals are drawn with: ``theme`` (black on white in the light theme, white on
    black in the dark one) or one of the two schemes whatever the theme (``[terminal] colors``,
    ``params.terminal_color_scheme`` by default).

    Before the themes the setting was ``[terminal] color_scheme``, black on white unless the user
    chose white on black.  Only that choice is carried over: a stored black on white cannot be
    told from the default of then (the Settings dialog wrote it at every OK), and following the
    theme is black on white in the light theme anyway."""
    value = _cfg.get("terminal", "colors", fallback=None)
    if value is None:
        if _cfg.get("terminal", "color_scheme", fallback=None) == theme_colors.TERMINAL_WHITE_ON_BLACK:
            return theme_colors.TERMINAL_WHITE_ON_BLACK
        value = params.terminal_color_scheme
    return value if value in theme_colors.TERMINAL_SCHEMES else theme_colors.TERMINAL_THEME


def get_theme() -> str:
    """The theme of the interface: ``light`` (the look of before the themes), ``dark`` or
    ``system``, the colour scheme of the desktop (``[interface] theme``,
    ``params.interface_theme`` by default)."""
    return theme_colors.check_theme(_cfg.get("interface", "theme", fallback=params.interface_theme),
                                    theme_colors.check_theme(params.interface_theme, theme_colors.THEME_LIGHT))


def add_theme_listener(callback):
    """*callback(theme)* is called when another theme is chosen."""
    _theme_listeners.append(callback)


def set_theme(theme: str):
    theme = theme_colors.check_theme(theme, get_theme())
    changed = theme != get_theme()
    if "interface" not in _cfg:
        _cfg["interface"] = {}
    _cfg["interface"]["theme"] = theme
    _CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(_CONFIG_FILE, "w") as f:
        _cfg.write(f)
    if changed:
        for cb in _theme_listeners:
            cb(theme)


def get_content_font_size() -> int:
    return _cfg.getint("content", "font_size", fallback=params.content_font_size)


def add_content_font_size_listener(callback):
    _content_font_size_listeners.append(callback)


def set_content_font_size(size: int):
    size = max(6, min(48, size))
    if "content" not in _cfg:
        _cfg["content"] = {}
    _cfg["content"]["font_size"] = str(size)
    _CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(_CONFIG_FILE, "w") as f:
        _cfg.write(f)
    for cb in _content_font_size_listeners:
        cb(size)


def get_system_font_size() -> int:
    return _cfg.getint("interface", "font_size", fallback=params.system_font_size)


def add_system_font_size_listener(callback):
    _system_font_size_listeners.append(callback)


def set_system_font_size(size: int):
    size = max(6, min(48, size))
    if "interface" not in _cfg:
        _cfg["interface"] = {}
    _cfg["interface"]["font_size"] = str(size)
    _CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(_CONFIG_FILE, "w") as f:
        _cfg.write(f)
    for cb in _system_font_size_listeners:
        cb(size)


def _system_locale_lang() -> str:
    for var in ("LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"):
        val = os.environ.get(var, "")
        if val and val != "C" and val != "POSIX":
            return val[:2].lower()
    try:
        code = locale.getdefaultlocale()[0]
        if code:
            return code[:2].lower()
    except Exception:
        pass
    return 'en'


def _default_priority(lang: str) -> list:
    """The priority list of a user who never set one: *lang*, then English for the lab texts
    that lack it (a German user on a French lab whose texts exist in French and English reads
    English, not French)."""
    return [lang] if lang == 'en' else [lang, 'en']


def get_language_priority() -> list:
    """Return the user's language priority list (most preferred first)."""
    raw = _cfg.get("interface", "language_priority", fallback='')
    if raw:
        return [c.strip() for c in raw.split(',') if c.strip()]
    # Fallback: old single-language setting or system locale
    single = _cfg.get("interface", "language", fallback=_system_locale_lang())
    return _default_priority(single)


def get_language() -> str:
    """Return the highest-priority language (compat helper)."""
    p = get_language_priority()
    return p[0] if p else 'en'


def add_language_listener(callback):
    _language_listeners.append(callback)


def set_language_priority(priority: list):
    if "interface" not in _cfg:
        _cfg["interface"] = {}
    _cfg["interface"]["language_priority"] = ','.join(priority)
    _CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(_CONFIG_FILE, "w") as f:
        _cfg.write(f)
    for cb in _language_listeners:
        cb(priority)


def set_language(lang: str):
    """Compat wrapper: set a single preferred language."""
    set_language_priority([lang])


def save(font_size: int, colors: str):
    """The settings of the terminals: the font size and the colours (``get_terminal_colors()``).
    ``color_scheme``, the setting of before the themes, is written too: a GUI of an older version
    reading the same file (a home directory shared by workstations) draws its terminals with it."""
    if colors not in theme_colors.TERMINAL_SCHEMES:
        colors = theme_colors.TERMINAL_THEME
    if "terminal" not in _cfg:
        _cfg["terminal"] = {}
    _cfg["terminal"]["font_size"] = str(font_size)
    _cfg["terminal"]["colors"] = colors
    _cfg["terminal"]["color_scheme"] = theme_colors.terminal_scheme(colors, False)
    _CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(_CONFIG_FILE, "w") as f:
        _cfg.write(f)


def get_schema_curved() -> bool:
    return _cfg.getboolean("schema", "curved", fallback=False)


def get_schema_sep() -> int:
    return _cfg.getint("schema", "sep", fallback=3)


def get_schema_use_icons() -> bool:
    return _cfg.getboolean("schema", "use_icons", fallback=False)


def save_schema(curved: bool, sep: int, use_icons: bool):
    if "schema" not in _cfg:
        _cfg["schema"] = {}
    _cfg["schema"]["curved"] = str(curved).lower()
    _cfg["schema"]["sep"] = str(sep)
    _cfg["schema"]["use_icons"] = str(use_icons).lower()
    _CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(_CONFIG_FILE, "w") as f:
        _cfg.write(f)


def get_show_lab_details() -> bool:
    """The Details button of the Open project dialog as the user left it: the details of each
    lab (the languages it exists in, whether its projects can be saved) are shown beside it
    (not shown until the button is pressed once).  The button was the Languages button at
    first: its state (``show_languages``) is read until the new one is written."""
    for key in ("show_details", "show_languages"):
        if _cfg.has_option("labs", key):
            try:
                return _cfg.getboolean("labs", key)
            except ValueError:      # a value written by hand that is no boolean
                return False
    return False


def set_show_lab_details(shown: bool):
    if "labs" not in _cfg:
        _cfg["labs"] = {}
    _cfg["labs"]["show_details"] = str(bool(shown)).lower()
    _CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(_CONFIG_FILE, "w") as f:
        _cfg.write(f)


load()
