"""Sizes as a person writes and reads them: ``10G``, ``4.2 GiB`` (standard library only)."""
import re

_UNITS = {'': 1, 'K': 1 << 10, 'M': 1 << 20, 'G': 1 << 30, 'T': 1 << 40}
_SIZE_RE = re.compile(r'^(\d+(?:\.\d+)?)([KMGT]?)$', re.ASCII | re.IGNORECASE)


def parse_size(text: str) -> int:
    """The bytes of ``"10G"``, ``"500M"``, ``"1.5G"``, ``"0"`` (the units are powers of 1024, a
    number alone is in bytes); a ``ValueError`` for anything else.  The web front-end, which
    does not import this package, reads the sizes of its configuration in the same way
    (``sreweb.config.parse_size``)."""
    match = _SIZE_RE.match(str(text).strip())
    if match is None:
        raise ValueError(f"not a size: {text!r}")
    return int(float(match.group(1)) * _UNITS[match.group(2).upper()])


def size_text(size: int) -> str:
    """*size* bytes for a message: ``10 GiB``, ``4.2 GiB``, ``512 MiB``."""
    unit, name = (1 << 30, 'GiB') if size >= 1 << 30 else (1 << 20, 'MiB')
    return f"{size / unit:.1f}".removesuffix('.0') + f" {name}"
