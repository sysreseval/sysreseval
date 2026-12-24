"""Periods as a person writes them: ``"4h"``, ``"30m"``, ``"2d"``, ``"infinity"``, or a number of
seconds (standard library only)."""
import math
import re

#: The word of a period that never ends.
INFINITY = "infinity"
#: What a period is written like, for the message of a value that is none.
EXPECTED = 'a number of seconds, "90s", "30m", "4h", "2d" or "infinity"'

_UNITS = {'': 1, 's': 1, 'm': 60, 'h': 3600, 'd': 86400}
_PERIOD_RE = re.compile(r'^(\d+(?:\.\d+)?)\s*([smhd]?)$', re.ASCII)


def parse_period(value) -> float:
    """The seconds of a period: a number of seconds (``0`` = no time at all), a string with a
    unit (``"90s"``, ``"30m"``, ``"4h"``, ``"2d"``; a number alone is in seconds) or
    ``"infinity"`` (``math.inf``, as the float of that value).  A ``ValueError`` for anything
    else: a boolean, a negative number, a number that is none, another text.  The grammar of the
    durations of the web front-end (``sreweb.config.parse_duration``), plus infinity."""
    if isinstance(value, bool):
        raise ValueError(f"not a period: {value!r}")
    if isinstance(value, (int, float)):
        try:
            seconds = float(value)
        except OverflowError:               # a whole number no float holds
            seconds = math.nan
        if math.isnan(seconds) or seconds < 0:
            raise ValueError(f"not a period: {value!r}")
        return seconds
    if not isinstance(value, str):
        raise ValueError(f"not a period: {value!r}")
    text = value.strip()
    if text == INFINITY:
        return math.inf
    match = _PERIOD_RE.match(text)
    if match is None:
        raise ValueError(f"not a period: {value!r}")
    seconds = float(match.group(1)) * _UNITS[match.group(2)]
    if math.isinf(seconds):                 # digits no float holds: not the word of a period without end
        raise ValueError(f"not a period: {value!r}")
    return seconds


def fault(value) -> str | None:
    """What is wrong with *value* as a period, ``None`` when it is one."""
    try:
        parse_period(value)
    except ValueError:
        return f"{EXPECTED} is expected"
    return None


def period_text(seconds: float) -> str:
    """*seconds* for a message: ``4 h``, ``30 min``, ``2 d``, ``90 s``, ``no end``."""
    if math.isinf(seconds):
        return "no end"
    for unit, name in ((86400, 'd'), (3600, 'h'), (60, 'min')):
        if seconds >= unit and seconds % unit == 0:
            return f"{int(seconds // unit)} {name}"
    return f"{seconds:g} s"
