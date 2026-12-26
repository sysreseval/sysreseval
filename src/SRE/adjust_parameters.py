"""The parameters a script of a lab adjusts when a project starts.

A lab file, or the ``titles.json`` of its directory (``"@attributes"``), may name a Python
script::

    adjust_parameters = "../tools/conditions.py"

run **once, when a project of the lab starts** (``sre start``, ``sre restore``,
``sre pre-start-exam``).  The script defines one function::

    def adjust_parameters(context):
        if context.privileged:
            return None
        return {"no_mark_on_self_grade": False, "max_hint_level": 1, "flavor": "medium"}

which gets a :class:`Context` (who starts the project, where, when, and the parameters as the
lab file and the ``titles.json`` leave them) and returns ``None`` or a table: attributes of
``params.titles_attribute_kinds`` (all but the one that names the script), each with a value of
its kind, and under ``params.adjusted_flavor_keyword`` the flavor the project starts with (the
name of a preset or a table of field values, as ``"@flavors"`` of a ``titles.json``).

The answer is checked (:func:`checked`), set on the lab module, and kept in the project
(``.private/adjusted_parameters.json``: :func:`record`, :func:`write`, :func:`read`): every
later command of the project sets its attributes again, over what the lab file and the
``titles.json`` say then.  The script itself never runs again for that project.  The same
record is a key of each archive of the project, so that an evaluation graded again gets the
parameters it had (:func:`applied`).

Any fault is an :class:`AdjustError`, whose text names the script and what is wrong: the start
is refused (the caller says so, and tells a student no more than that the lab cannot be used).

The script is code of the lab tree, like the lab file: it must be under one of the directories
lab files are taken from, and it is loaded where the lab file is, after root was given up on a
host that gives it up.

Of SRE this module imports ``params`` and ``titles_settings`` (the kinds of the attributes and
the flavor).  It reads no state of the command: its callers hand it plain values.
"""
import contextlib
import copy
import dataclasses
import datetime
import importlib.util
import json
import os
import stat
import traceback
import types
import typing

from . import params, titles_settings


class AdjustError(ValueError):
    """The script that adjusts the parameters of a lab cannot be used, or its answer, or what
    a project kept of it."""


#: the name the module of a script is loaded under (never registered)
SCRIPT_MODULE_NAME = 'srelab_adjust_parameters'


def adjustable() -> tuple:
    """The attributes a script may set: those a ``titles.json`` may, but the one that names
    the script."""
    return tuple(name for name in params.titles_attribute_kinds if name != params.adjust_parameters_attribute)


@dataclasses.dataclass(frozen=True)
class Context:
    """What the function of a script is told about the project that starts."""
    #: the login of who the project is for (the Unix login at the host, the login of the web site)
    user: str
    #: the lab as it is listed (``sre/dhcp.py``), or its path for a lab started by path
    lab: str
    #: the lab file, links resolved
    lab_file: str
    #: ``params.origin_local`` (at the host itself) or ``params.origin_web`` (the web site)
    origin: str
    hostname: str
    #: the project is started by root or by an instructor: neither a student's own start nor
    #: the project of an exam, which is started for the student
    privileged: bool
    debug_project: bool
    instructor_mode: bool
    #: the project is started for an exam (the host is in exam mode, or the web site starts
    #: the project of one of its exams)
    exam: bool
    #: the project is restored from a save (its data, and so its flavor, are those of the save)
    restore: bool
    #: when the project starts (local time)
    now: datetime.datetime
    #: the attributes a script may set that the lab has, as the lab file and the ``titles.json``
    #: of its directory leave them (read-only)
    attributes: typing.Mapping
    #: the flavor that ``titles.json`` gives the lab (a preset name or a table), else ``None``
    flavor: object
    #: the module of the lab, to read
    module: object


def current_attributes(module) -> typing.Mapping:
    """The attributes of :func:`adjustable` that the lab *module* has now, copied, read-only:
    what a :class:`Context` tells of them."""
    return types.MappingProxyType({name: copy.deepcopy(getattr(module, name))
                                   for name in adjustable() if hasattr(module, name)})


#
# The script
#

def anchored(attributes: dict, directory: str) -> dict:
    """*attributes* as a ``titles.json`` of *directory* gives them
    (``titles_settings.attributes_of``), the script it names made absolute: a relative name
    there is relative to that directory, while one in a lab file is relative to the directory
    of the lab file (:func:`script_of`).  ``""`` (no script) and any other attribute are left."""
    value = attributes.get(params.adjust_parameters_attribute)
    if not isinstance(value, str) or value == '' or os.path.isabs(value):
        return attributes
    return {**attributes, params.adjust_parameters_attribute: os.path.normpath(os.path.join(directory, value))}


def _authorized(path: str, authorized_dirs) -> bool:
    """*path* (resolved) is below one of *authorized_dirs*, links resolved there too."""
    for directory in authorized_dirs:
        top = os.path.realpath(directory)
        if os.path.commonpath([top, path]) == top and path != top:
            return True
    return False


def script_path(value, base_dir: str, authorized_dirs=None) -> str | None:
    """The script the attribute value *value* names, links resolved; ``None`` for no script
    (``None`` or ``""``).  A relative name is relative to *base_dir*.  An :class:`AdjustError`
    for a value that names no script, a file that is not there, or one that is not under one
    of *authorized_dirs* (``params.authorized_src_dir`` by default: where lab files are taken
    from)."""
    if value is None or value == '':
        return None
    fault = titles_settings.script_fault(value)
    if fault is not None:
        raise AdjustError(f"{params.adjust_parameters_attribute} = {value!r}: {fault}")
    path = os.path.realpath(value if os.path.isabs(value) else os.path.join(base_dir, value))
    try:
        regular = stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        regular = False
    if not regular:
        raise AdjustError(f"the script {path} does not exist (or is not a file)")
    if not _authorized(path, params.authorized_src_dir if authorized_dirs is None else authorized_dirs):
        raise AdjustError(f"the script {path} is not in a directory labs are taken from")
    return path


def script_of(module, lab_file) -> str | None:
    """The script the lab *module* names (:func:`script_path`), ``None`` without one.  A
    relative name is relative to the real directory of *lab_file*: a name a ``titles.json``
    gave was made absolute when it was set (:func:`anchored`)."""
    value = getattr(module, params.adjust_parameters_attribute, None)
    return script_path(value, os.path.dirname(os.path.realpath(lab_file)))


def _told(error: BaseException, path: str) -> str:
    """``Type: message``, and the line of *path* the error comes from when it comes from there."""
    text = f"{type(error).__name__}: {error}"
    lines = [frame.lineno for frame in traceback.extract_tb(error.__traceback__)
             if os.path.realpath(frame.filename) == path]
    return f"{text} (line {lines[-1]})" if lines else text


def load(path: str):
    """The function ``params.adjust_parameters_function`` of the script *path*.  The file is
    executed here: to be called where the code of a lab may run."""
    try:
        spec = importlib.util.spec_from_file_location(SCRIPT_MODULE_NAME, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    except (Exception, SystemExit) as e:
        raise AdjustError(f"the script {path} cannot be loaded: {_told(e, path)}")
    function = getattr(module, params.adjust_parameters_function, None)
    if not callable(function):
        raise AdjustError(f"the script {path} defines no function {params.adjust_parameters_function}(context)")
    return function


def ask(function, context: Context, path: str):
    """What *function* (:func:`load`) answers for *context*, as it comes."""
    try:
        return function(context)
    except (Exception, SystemExit) as e:
        raise AdjustError(f"the script {path} failed: {_told(e, path)}")


#
# The answer
#

def _plain(value):
    """*value* with its tuples as lists, all the way down: an archive gives its arrays back as
    tuples, and the attributes are checked as a JSON file would give them."""
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    return value


def _checked_attributes(table: dict, what: str) -> dict:
    """The attributes of *table*, each one a script may set with a value of its kind, as JSON
    gives them back."""
    attributes = {}
    for name, value in table.items():
        if not isinstance(name, str):
            raise AdjustError(f"{what}: {name!r} is not the name of an attribute")
        if name not in adjustable():
            raise AdjustError(f"{what}: {name!r} is not a parameter a script may adjust "
                              f"(one of {', '.join(sorted(adjustable()))}, or "
                              f"{params.adjusted_flavor_keyword})")
        fault = titles_settings.attribute_fault(name, value)
        if fault is not None:
            raise AdjustError(f"{what}: {fault}")
        attributes[name] = value
    try:
        # what every later command of the project will read in the file, the start sets too
        return json.loads(json.dumps(attributes))
    except (TypeError, ValueError) as e:
        raise AdjustError(f"{what}: these values cannot be kept ({e})")


def checked(answer, flavor_cls, path: str) -> tuple:
    """``(attributes, flavor value, built flavor)`` of the *answer* of the script *path*:
    the attributes it sets (``{}`` for none), the flavor it gives as it wrote it (``None`` for
    none) and as ``titles_settings.build_flavor`` builds it for the ``Flavor`` class
    *flavor_cls* of the lab (``(flavor, preset name)``, ``None`` for none).  An
    :class:`AdjustError` for an answer that is no table, a name a script may not set, a value
    that is not of its kind, a flavor the lab does not take."""
    what = f"the script {path}"
    if answer is None:
        return {}, None, None
    if not isinstance(answer, dict):
        raise AdjustError(f"{what} returned {answer!r}: a table {{attribute: value}}, or None, is expected")
    table = _plain(answer)
    value = table.pop(params.adjusted_flavor_keyword, None)
    attributes = _checked_attributes(table, what)
    if value is None:
        return attributes, None, None
    fault = titles_settings.flavor_fault(value)
    if fault is not None:
        raise AdjustError(f"{what}: {params.adjusted_flavor_keyword}: {fault}")
    try:
        built = titles_settings.build_flavor(flavor_cls, value)
        value = json.loads(json.dumps(value))
    except (titles_settings.SettingsError, TypeError, ValueError) as e:
        raise AdjustError(f"{what}: {params.adjusted_flavor_keyword}: {e}")
    return attributes, value, built


#
# What a project keeps of it
#

def record(attributes: dict, flavor, script: str | None) -> dict | None:
    """What a project keeps of an answer: its *attributes*, the *flavor* it started with when
    the script gave it (``None``: the script gave none, or another one was used), the *script*.
    ``None`` when there is nothing to keep (no attribute and no flavor)."""
    if not attributes and flavor is None:
        return None
    kept = {params.adjusted_attributes_keyword: dict(attributes)}
    if flavor is not None:
        kept[params.adjusted_flavor_keyword] = flavor
    if script is not None:
        kept[params.adjusted_script_keyword] = script
    return kept


def clean(raw, what: str = "the adjusted parameters") -> dict:
    """The record *raw* (the content of the file of a project, the key of an archive), checked
    again: a table whose attributes are those a script may set, each with a value of its kind,
    a flavor that is a name or a table, a script that is a name.  Any other key is dropped.
    An :class:`AdjustError` otherwise: nothing of a faulty record is applied."""
    raw = _plain(raw)
    if not isinstance(raw, dict):
        raise AdjustError(f"{what}: {raw!r} is not a table")
    table = raw.get(params.adjusted_attributes_keyword, {})
    if not isinstance(table, dict):
        raise AdjustError(f"{what}: {params.adjusted_attributes_keyword}: {table!r} is not a table")
    kept = {params.adjusted_attributes_keyword: _checked_attributes(table, what)}
    flavor = raw.get(params.adjusted_flavor_keyword)
    if flavor is not None:
        fault = titles_settings.flavor_fault(flavor)
        if fault is not None:
            raise AdjustError(f"{what}: {params.adjusted_flavor_keyword}: {fault}")
        kept[params.adjusted_flavor_keyword] = flavor
    script = raw.get(params.adjusted_script_keyword)
    if script is not None:
        if not isinstance(script, str):
            raise AdjustError(f"{what}: {params.adjusted_script_keyword}: {script!r} is not a name")
        kept[params.adjusted_script_keyword] = script
    return kept


def write(path, kept: dict) -> None:
    """Create the file *path* of a project (mode 0600) with the record *kept*
    (:func:`record`); it must not exist yet."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(kept, f, ensure_ascii=False, sort_keys=True)
        f.write('\n')


def read(path) -> dict | None:
    """The record of the file *path* of a project (:func:`clean`), ``None`` for a project
    without one.  The file is opened without following a link and without waiting, must be a
    regular file, and no more than ``params.adjusted_parameters_max_size`` bytes of it are
    read; an :class:`AdjustError` for a file that cannot be read or whose content is faulty."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_NOCTTY', 0))
    except FileNotFoundError:
        return None
    except OSError as e:
        raise AdjustError(f"{path} cannot be read ({e.strerror or e})")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise AdjustError(f"{path} is not a file")
        raw = b''
        while len(raw) <= params.adjusted_parameters_max_size:
            chunk = os.read(fd, params.adjusted_parameters_max_size + 1 - len(raw))
            if not chunk:
                break
            raw += chunk
    except OSError as e:
        raise AdjustError(f"{path} cannot be read ({e.strerror or e})")
    finally:
        os.close(fd)
    if len(raw) > params.adjusted_parameters_max_size:
        raise AdjustError(f"{path} holds more than {params.adjusted_parameters_max_size} bytes")
    try:
        content = json.loads(raw.decode('utf-8'))
    except ValueError as e:
        raise AdjustError(f"{path} is not a JSON document ({e})")
    return clean(content, str(path))


def attributes_of(kept: dict | None) -> dict:
    """The attributes of the record *kept* (``{}`` for none)."""
    return {} if kept is None else dict(kept.get(params.adjusted_attributes_keyword, {}))


def of_archive(archive: dict, what: str = "the adjusted parameters of the archive") -> dict | None:
    """The record of the evaluation *archive* (its key
    ``params.archive_adjusted_parameters_keyword``), checked (:func:`clean`); ``None`` for an
    archive without the key: its project had none."""
    raw = archive.get(params.archive_adjusted_parameters_keyword)
    return None if raw is None else clean(raw, what)


def apply(module, kept: dict | None) -> dict:
    """Set on the lab *module* the attributes of the record *kept*:
    ``{attribute: (value of before, value)}`` (``titles_settings.apply``), ``{}`` for none."""
    return titles_settings.apply(module, attributes_of(kept))


class Applied:
    """The records of several projects set on one lab *module*, one at a time: for a command
    that grades the archives of several projects with one module, each with the parameters
    its project had."""

    def __init__(self, module):
        self._module = module
        self._changes = {}

    def set(self, kept: dict | None) -> dict:
        """The module as it was before any record, then the attributes of *kept* on it."""
        self.undo()
        self._changes = apply(self._module, kept)
        return self._changes

    def undo(self) -> None:
        """The module as it was before any record."""
        for name, (before, _) in self._changes.items():
            if before is titles_settings.UNSET:
                if hasattr(self._module, name):
                    delattr(self._module, name)
            else:
                setattr(self._module, name, before)
        self._changes = {}


@contextlib.contextmanager
def applied(module, kept: dict | None):
    """The attributes of the record *kept* set on the lab *module* for the time of the block,
    then the module as it was."""
    setting = Applied(module)
    try:
        yield setting.set(kept)
    finally:
        setting.undo()


def as_text(kept: dict | None) -> str:
    """The record *kept* on one line, for a cell of a spreadsheet or a line of a screen:
    ``name=value; …`` in the order of the names, the flavor last; ``''`` for none."""
    if not kept:
        return ''

    def told(value) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)

    parts = [f"{name}={told(value)}" for name, value in sorted(attributes_of(kept).items())]
    flavor = kept.get(params.adjusted_flavor_keyword)
    if flavor is not None:
        parts.append(f"{params.adjusted_flavor_keyword}={told(flavor)}")
    return '; '.join(parts)
