"""TOML written by the set-up: a small writer (the standard library reads TOML and does not
write it), and the transformation of a main configuration file (``web.toml``, ``agent.toml``).

The transformation leaves the file of the administrator as it is but for three things: the keys
the installer manages are commented out (their values go to the files of ``web.d`` /
``agent.d``, where a key given twice would be refused by the loader), the example ``[[hosts]]``
entry is commented out, and ``import`` names the directory.  It works on lines, so that every
comment and every other setting stay where they are, and it is checked by reading the result
back with ``tomllib``: a key written in a form the line scanner does not follow (a dotted key,
a quoted key) is reported instead of being left active."""
import math
import re
import tomllib

_BARE_KEY_RE = re.compile(r'^[A-Za-z0-9_-]+$')
_KEY_LINE_RE = re.compile(r'^\s*([A-Za-z0-9_-]+)\s*=')
_TABLE_RE = re.compile(r'^\s*\[\s*([^\[\]]+?)\s*\]\s*(#.*)?$')
_ARRAY_RE = re.compile(r'^\s*\[\[\s*([^\[\]]+?)\s*\]\]\s*(#.*)?$')
#: How many lines one value may take (a multi-line array or string) before the scanner gives up.
_MAX_VALUE_LINES = 400
_SHORT_ESCAPES = {'\\': '\\\\', '"': '\\"', '\n': '\\n', '\t': '\\t', '\r': '\\r', '\b': '\\b', '\f': '\\f'}


class TransformError(ValueError):
    """The file cannot be transformed safely: said to the administrator, nothing written."""


def toml_string(text: str) -> str:
    """*text* as a TOML basic string: backslash and quote escaped, the control characters as
    escapes, everything else as it is (a ``$``, a ``#``, a ``'`` need nothing)."""
    out = []
    for ch in text:
        if ch in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[ch])
        elif ord(ch) < 0x20 or ord(ch) == 0x7f:
            out.append(f'\\u{ord(ch):04x}')
        else:
            out.append(ch)
    return '"' + ''.join(out) + '"'


def toml_key(key: str) -> str:
    return key if _BARE_KEY_RE.match(key) else toml_string(key)


def toml_value(value) -> str:
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("a number that is not finite cannot be written")
        return repr(value)
    if isinstance(value, str):
        return toml_string(value)
    if isinstance(value, (list, tuple)):
        if any(isinstance(v, dict) for v in value):
            raise ValueError("an array of tables is written as [[name]] blocks, not as a value")
        return '[' + ', '.join(toml_value(v) for v in value) + ']'
    raise ValueError(f"a value of type {type(value).__name__} cannot be written")


def _is_table_array(value) -> bool:
    return isinstance(value, (list, tuple)) and bool(value) and all(isinstance(v, dict) for v in value)


def _emit(data: dict, path: str, lines: list):
    """The plain keys of *data*, then its tables, then its arrays of tables (TOML reads the
    keys under a header up to the next header: the plain ones must come first)."""
    for key, value in data.items():
        if not isinstance(value, dict) and not _is_table_array(value):
            lines.append(f"{toml_key(key)} = {toml_value(value)}")
    for key, value in data.items():
        if isinstance(value, dict):
            name = f"{path}{toml_key(key)}"
            if any(not isinstance(v, dict) and not _is_table_array(v) for v in value.values()) or not value:
                lines.extend(['', f"[{name}]"])
            _emit(value, name + '.', lines)
    for key, value in data.items():
        if _is_table_array(value):
            name = f"{path}{toml_key(key)}"
            for entry in value:
                lines.extend(['', f"[[{name}]]"])
                _emit(entry, name + '.', lines)


def dumps(data: dict, comment: str = '') -> str:
    """*data* as a TOML document, after *comment* (its lines, each made a comment).  What
    ``tomllib.loads`` gives back is *data*."""
    lines = [('# ' + line).rstrip() for line in comment.splitlines()]
    body = []
    _emit(data, '', body)
    if lines and body and body[0] != '':
        lines.append('')
    return '\n'.join(lines + body).strip('\n') + '\n'


# ---------------------------------------------------------------------------------------------
# The transformation of a main file

def _value_end(lines: list, start: int) -> int:
    """The index of the last line of the value that starts at ``lines[start]`` (a key line):
    the same line, but for an array or a string written on several."""
    for end in range(start, min(len(lines), start + _MAX_VALUE_LINES)):
        try:
            tomllib.loads('\n'.join(lines[start:end + 1]))
        except tomllib.TOMLDecodeError:
            continue
        return end
    raise TransformError(f"line {start + 1}: the value of {lines[start].split('=')[0].strip()} "
                         "cannot be read")


def _scan(lines: list):
    """Yield ``(kind, table, key, first, last)`` for what the lines hold: ``('key', 'auth.ldap',
    'uri', i, j)`` for a key and the lines of its value, ``('array', 'hosts', '', i, j)`` for a
    ``[[hosts]]`` entry, from its header to its last key.  Comments and blank lines are nobody's."""
    table, i = '', 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            i += 1
            continue
        array = _ARRAY_RE.match(line)
        if array:
            table, last, j = array.group(1), i, i + 1
            while j < len(lines):
                s = lines[j].strip()
                if _ARRAY_RE.match(lines[j]) or _TABLE_RE.match(lines[j]):
                    break
                if s and not s.startswith('#'):
                    last = _value_end(lines, j) if _KEY_LINE_RE.match(lines[j]) else j
                    j = last
                j += 1
            yield 'array', table, '', i, last
            i = last + 1
            continue
        header = _TABLE_RE.match(line)
        if header:
            table = header.group(1)
            i += 1
            continue
        key = _KEY_LINE_RE.match(line)
        if key:
            last = _value_end(lines, i)
            yield 'key', table, key.group(1), i, last
            i = last + 1
            continue
        i += 1      # a form the scanner does not follow: the check of the result decides


def _comment(lines: list, first: int, last: int, prefix: str):
    for k in range(first, last + 1):
        if lines[k].strip() and not lines[k].lstrip().startswith('#'):
            lines[k] = prefix + lines[k]


def _lookup(data: dict, table: str):
    for part in filter(None, table.split('.')):
        data = data.get(part) if isinstance(data, dict) else None
        if data is None:
            return {}
    return data if isinstance(data, dict) else {}


def comment_out(text: str, owned, *, marker: str, array: str = '', drop=None, name: str = 'the file'):
    """*text* with every key of *owned* (``(table, key)`` pairs, ``''`` the top level) commented
    out behind *marker*, and with the entries of the array of tables *array* that *drop* accepts
    (the entry as a dict → bool) commented out behind ``# ``.

    Returns ``(new text, taken)``: *taken* lists what was commented out, ``'auth.ldap.uri'`` for
    a key and ``'[[hosts]] a01'`` for an entry.  ``TransformError`` when the result still sets one
    of them, or no longer reads as TOML."""
    owned = set(owned)
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise TransformError(f"{name} does not read as TOML: {e}") from e
    lines = text.split('\n')
    taken = []
    for kind, table, key, first, last in list(_scan(lines)):
        if kind == 'key' and (table, key) in owned:
            _comment(lines, first, last, marker)
            taken.append(f"{table}.{key}" if table else key)
        elif kind == 'array' and array and drop is not None and table == array:
            try:
                entry = tomllib.loads('\n'.join(lines[first:last + 1]))[array][0]
            except (tomllib.TOMLDecodeError, KeyError, IndexError, TypeError):
                continue
            if drop(entry):
                _comment(lines, first, last, '# ')
                taken.append(f"[[{array}]] {entry.get('name', '')}".rstrip())
    result = '\n'.join(lines)
    try:
        data = tomllib.loads(result)
    except tomllib.TOMLDecodeError as e:
        raise TransformError(f"{name} does not read as TOML once its managed keys are commented out: {e}") from e
    for table, key in sorted(owned):
        if key in _lookup(data, table):
            where = f"[{table}] {key}" if table else key
            raise TransformError(f"{name}: {where} is written in a form this installer does not follow: "
                                 "comment it out by hand and run it again")
    if array and drop is not None:
        entries = data.get(array, [])
        if isinstance(entries, list) and any(isinstance(e, dict) and drop(e) for e in entries):
            raise TransformError(f"{name}: an example [[{array}]] entry is written in a form this installer "
                                 "does not follow: remove it by hand and run it again")
    return result, taken


def with_import(text: str, entry: str, *, note: str = '', name: str = 'the file') -> str:
    """*text* with *entry* among the paths of its ``import`` key: added to the list the file
    already has, or as a new ``import`` line at the very top of the file (a top-level key must
    come before any table, and there it parts no comment from the key it explains), after
    *note* (comment lines)."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise TransformError(f"{name} does not read as TOML: {e}") from e
    current = data.get('import', [])
    if isinstance(current, str):
        current = [current]
    if not isinstance(current, list) or not all(isinstance(c, str) for c in current):
        raise TransformError(f"{name}: import must be a path or a list of paths")
    if entry in current or entry + '/' in current:
        return text
    lines = text.split('\n')
    new_line = f"import = {toml_value([*current, entry])}"
    for kind, table, key, first, last in _scan(lines):
        if kind == 'key' and table == '' and key == 'import':
            lines[first:last + 1] = [new_line]
            return '\n'.join(lines)
    if 'import' in data:
        raise TransformError(f"{name}: import is written in a form this installer does not follow")
    block = [('# ' + line).rstrip() for line in note.splitlines()] + [new_line]
    if lines and lines[0].strip():
        block.append('')
    return '\n'.join(block + lines)
