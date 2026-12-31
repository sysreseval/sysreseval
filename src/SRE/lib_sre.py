import contextlib
import datetime
import enum
import fnmatch
import re as _re
import os
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import math

from dataclasses import asdict

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Tuple

import zstandard as zstd

from pathlib import Path

import msgpack
import json
import random
from netaddr import EUI
from dataclasses import dataclass, fields
from ipaddress import (
    ip_address,
    ip_interface,
    ip_network,
    IPv4Address, IPv6Address,
    IPv4Interface, IPv6Interface,
    IPv4Network, IPv6Network
)

from . import params
from .engine import get_engine, engine_name_of_project, EngineError, SwitchModesUnsupported
from .form_spec import FIELD_RE as _FORM_SPEC_FIELD_RE, form_fields as _form_fields
from .form_spec import shuffled_choices  # noqa: F401 (re-exported for the labs)
from .common import (QuestionText, QuestionDummy, GradeElement, GradePart, InfoMachine, InfoLab, InfoInterface,
                     InfoSwitch, TranslatedText, _tt_hash_str)
from .utils import log_error, log_to_host, error_quit, log_debug, normalized_weight, local_save_restore_allowed, \
    link_states_shown, max_self_grades_in_exam, set_hint_settings, lab_module, sources_of_lab
from . import adjust_parameters
from . import source_ids
from . import hint_penalties
from . import hint_penalties as hint_penalties_module   # (add_grade_element() has a parameter of that name)
from . import hint_messages as hint_messages_module     # (the question_*() methods have one of that name)
from . import hints as hints_log
from .instructor_text import (hint, hint_levels, instructor, keep_fragments, set_instructor_context,
                              strip_instructor)
from .informations import resolve_informations, resolve_text, info_subtitle, info_tag, info_ref, info_toc  # noqa: F401 (the info_* functions are re-exported for the labs)
from .operations_log import OperationsLog, format_grade, format_total
from .switch_console import SwitchConsole
from .params import SRE

# timeout slot of a switch test in Grade0._tests (the console of a switch has its own timeout)
_SWITCH_TEST_TIMEOUT = 0


class ErrorCategory(enum.Enum):
    ERROR = "ERROR"
    WARNING = "WARNING"


def write_error(string):
    print(string, file=sys.stderr)


def _lookup_translations(caller_globals: dict, text: str, inline: dict) -> dict:
    """Merge ``_TRANSLATIONS`` from a module's globals with inline kwargs.

    Inline kwargs take priority.  ``None`` values in ``_TRANSLATIONS`` are
    skipped (they mark strings not yet translated).
    """
    result = {}
    for lang, strings in caller_globals.get('_TRANSLATIONS', {}).items():
        val = strings.get(text)
        if val is not None and lang not in inline:
            result[lang] = val
    result.update(inline)
    return result


def tr(text: str, **langs) -> TranslatedText:
    """Build a TranslatedText with 'en' as the default language key.

    Looks up the caller module's ``_TRANSLATIONS`` dict for any language not
    already supplied as a keyword argument.  Inline kwargs take priority.
    ``None`` values in ``_TRANSLATIONS`` are skipped (placeholder for
    untranslated strings).

    ``_TRANSLATIONS`` must be defined **before** the first ``tr()`` call in
    the file, because module-level expressions are evaluated at import time.

    Usage in lab files::

        title = tr("My lab")              # translation from _TRANSLATIONS
        title = tr("My lab", fr="Mon TP") # inline, retro-compatible

    For labs whose primary language is not English, use :func:`make_tr` instead.
    """
    merged = _lookup_translations(sys._getframe(1).f_globals, text, langs)
    return TranslatedText({'en': text, **merged})


def make_tr(default_lang: str, translations: dict | None = None):
    """Return a tr() function bound to *default_lang* as the first-positional language.

    If *translations* is supplied explicitly it is used directly (no frame
    inspection).  Otherwise the caller module's globals are inspected for a
    ``_TRANSLATIONS`` dict at each call.

    In both cases ``_TRANSLATIONS`` (or the dict passed as *translations*) must
    be defined **before** the first ``tr()`` call in the file, because
    module-level expressions are evaluated at import time.

    Usage with explicit dict (no frame inspection)::

        _TRANSLATIONS = {'fr': {"Mon TP": "My lab"}}
        tr = make_tr('fr', translations=_TRANSLATIONS)
        title = tr("Mon TP")   # 'en' from _TRANSLATIONS

    Usage with frame inspection::

        tr = make_tr('fr')
        _TRANSLATIONS = {'en': {"Mon TP": "My lab"}}  # must come before tr() calls
        title = tr("Mon TP")
    """
    if translations is not None:
        _wrapped = {'_TRANSLATIONS': translations}

        def _tr(text: str, **langs) -> TranslatedText:
            merged = _lookup_translations(_wrapped, text, langs)
            return TranslatedText({default_lang: text, **merged})
    else:
        caller_globals = sys._getframe(1).f_globals

        def _tr(text: str, **langs) -> TranslatedText:
            merged = _lookup_translations(caller_globals, text, langs)
            return TranslatedText({default_lang: text, **merged})

    return _tr


def no_tr(text: str) -> str:
    """Marker for prepare-sre-translations: leave this string untranslated.

    Identity passthrough at runtime (returns *text* unchanged). It is purely a
    hint to the translation tooling so the wrapped string is never wrapped in
    tr() nor registered in _TRANSLATIONS — use it for short internal labels
    (e.g. grade-element titles) that are not natural-language prose.
    """
    return text


_PORT_WILDCARD_RE = _re.compile(r'^(\d*)(X+):(\d+)(?:/(\w+))?$', _re.IGNORECASE)


def _is_port_free(port: int, proto: str) -> bool:
    sock_type = socket.SOCK_DGRAM if proto == 'udp' else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, sock_type) as s:
        try:
            s.bind(('', port))
            return True
        except OSError:
            return False


def _resolve_port(spec: str, used: set) -> str:
    """Resolve a port spec, replacing trailing X wildcards with a free host port.

    E.g. '80XX:80/tcp' -> '8042:80/tcp' (first free port in 8000-8099).
    Specs without wildcards are returned unchanged.
    `used` is updated in-place to track ports already allocated in this call.
    """
    m = _PORT_WILDCARD_RE.match(spec)
    if not m:
        return spec
    prefix_str, x_str, container_port, proto = m.group(1), m.group(2), m.group(3), (m.group(4) or 'tcp').lower()
    range_size = 10 ** len(x_str)
    base = (int(prefix_str) if prefix_str else 0) * range_size
    for offset in range(range_size):
        host_port = base + offset
        key = (host_port, proto)
        if key not in used and _is_port_free(host_port, proto):
            used.add(key)
            return f"{host_port}:{container_port}/{proto}"
    error_quit(f"no free {proto} port in range {base}-{base + range_size - 1}")


def prepare_volume_directory(base: str, name: str) -> str:
    """Make the directory *name* of a volume under *base* (the public directory of the project,
    or its private mount directory), open to the machines that mount it (0o777), and return
    its path.  Every part of *name* must be a real directory, made here when missing: a link is
    never followed (a restored project comes from a file its student wrote, and a link in the
    place of a volume would open, and mount in the machine, the directory it points at).
    A directory that is open already is left as it is: after a restore the one of a public
    volume is the student's, whose mode this account may not set.  ``OSError`` otherwise."""
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, 'O_CLOEXEC', 0)
    parts = [part for part in Path(name).parts if part not in ('', '.')]
    if not parts or '..' in parts or Path(name).is_absolute():
        raise OSError(f"'{name}' is not a directory name under '{base}'")
    os.makedirs(base, exist_ok=True)
    fd = os.open(base, flags)
    try:
        for part in parts:
            try:
                os.mkdir(part, dir_fd=fd)
            except FileExistsError:
                pass
            below = os.open(part, flags | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = below
        if os.fstat(fd).st_mode & 0o7777 != 0o777:
            os.fchmod(fd, 0o777)
    finally:
        os.close(fd)
    return os.path.join(base, *parts)


def _lab_module():
    """The imported srelab module (``sys.modules['srelab']``; the one this thread imported
    when several projects are evaluated at once: ``utils.lab_module``), or ``None`` when no lab
    is loaded (unit tests, GUI)."""
    return lab_module()


def lab_ipv6_default():
    """Module-level ``ipv6`` option of the current lab (``params.default_ipv6`` when absent).

    ``None`` means "not specified": Kathara then applies its own ``enable_ipv6`` setting.
    """
    return getattr(_lab_module(), 'ipv6', params.default_ipv6)


def _resolve_xauth_cookie():
    """Return the validated hex X11 magic cookie from $SRE_XAUTH_COOKIE, or None.

    The env var is set by sre-wrapper (from `xauth list`) and preserved across
    sudo via env_keep.  When `sre start --xauth-file <file>` is used,
    action_start parses that file early (with privileges) and overrides this
    env var with the file's cookie before NetScheme is built.
    """
    cookie = os.environ.get(params.sre_xauth_cookie_env_variable)
    return cookie if cookie and _re.fullmatch(r'[0-9A-Fa-f]+', cookie) else None


def _resolve_x11_display():
    """Return the validated X display number from $SRE_X11_DISPLAY (digits), or None.

    The env var is set by the web agent, which runs one virtual X server per project on the
    pool host: the x11_host machines then get SRE_DISPLAY=<sre_host_ip>:<number> and their
    .bashrc points DISPLAY at it instead of <sre_host_ip>:0.  Never set on a workstation.
    """
    number = os.environ.get(params.sre_x11_display_env_variable)
    return number if number and _re.fullmatch(r'[0-9]{1,4}', number) else None


class _AppendOp:
    """A file-append operation registered via NetScheme0.append_to_file()."""
    __slots__ = ('filename', 'content', 'permissions', 'owner', 'mtime')

    def __init__(self, filename: str, content: bytes,
                 permissions: int | None, owner: str | None, mtime: float | None):
        self.filename = filename
        self.content = content
        self.permissions = permissions
        self.owner = owner
        self.mtime = mtime


class _IdempotentAppendOp:
    """An idempotent file-append operation registered via NetScheme0.idempotent_append_to_file().

    Appends content only if the file does not already end with it.
    Optionally sets permissions, ownership, and mtime regardless of whether content was appended.
    """
    __slots__ = ('filename', 'content', 'permissions', 'owner', 'mtime')

    def __init__(self, filename: str, content: bytes,
                 permissions: int | None, owner: str | None, mtime: float | None):
        self.filename = filename
        self.content = content
        self.permissions = permissions
        self.owner = owner
        self.mtime = mtime


class _FileOp:
    """A file-write operation registered via NetScheme0.file()."""
    __slots__ = ('filename', 'content', 'permissions', 'owner', 'mtime')

    def __init__(self, filename: str, content: bytes, permissions: int, owner: str, mtime: float):
        self.filename = filename
        self.content = content
        self.permissions = permissions
        self.owner = owner
        self.mtime = mtime


class _CmdOp(str):
    """A container command registered via NetScheme0.cmd().

    A ``str`` subclass (so every consumer that checks ``isinstance(op, str)`` or writes
    the op into a startup script keeps working) carrying the command's ``timeout`` in
    seconds (``0`` = no timeout).
    """

    def __new__(cls, command: str, timeout: int = 0):
        op = super().__new__(cls, command)
        op.timeout = timeout
        return op


class _HostCmdOp:
    """A host-side command registered via NetScheme0.host_cmd()."""
    __slots__ = ('command', 'timeout')

    def __init__(self, command: str, timeout: int = 0):
        self.command = command
        self.timeout = timeout


class _SwitchCmdOp:
    """A console command of a managed switch registered via NetScheme0.switch_cmd().

    Kept with the host operations of its step: it is run by ``sre`` itself, not in a container.
    """
    __slots__ = ('network', 'command')

    def __init__(self, network: str, command: str):
        self.network = network
        self.command = command


class _CpFromHostOp:
    """A deferred file-copy-from-host operation; file is read at execution time."""
    __slots__ = ('src_path', 'dest', 'permissions', 'owner', 'mtime')

    def __init__(self, src_path, dest: str, permissions, owner: str, mtime):
        self.src_path = src_path
        self.dest = dest
        self.permissions = permissions
        self.owner = owner
        self.mtime = mtime


class _CpToHostOp:
    """Copy a file from a container to the host files_dir."""
    __slots__ = ('src_path', 'dest_path', 'permissions')

    def __init__(self, src_path: str, dest_path: str, permissions: int = None):
        self.src_path = src_path  # absolute path inside the container
        self.dest_path = dest_path  # resolved absolute path on the host
        self.permissions = permissions  # mode to chmod on the host (None = leave as-is)


class _HostCallbackOp:
    """A host-side Python callback registered via NetScheme0.host_callback()."""
    __slots__ = ('callback',)

    def __init__(self, callback):
        self.callback = callback


class _TypedContainer:
    """Dynamic attribute bag accepting only values of ``_item_type`` (see the subclasses).

    Values are serialised with ``str()`` by :meth:`to_dict`; the ``Data0`` containers are
    rebuilt from those strings by ``Data0.from_dict``.
    """
    _item_type = object
    _type_name = "object"

    def __setattr__(self, name, value):
        if not isinstance(value, self._item_type):
            raise TypeError(f"{name}: expected {self._type_name}, got {type(value).__name__}")
        super().__setattr__(name, value)

    def __getitem__(self, name):
        return getattr(self, name)

    def to_dict(self):
        return {k: str(v) for k, v in self.__dict__.items()}


class _IPv4InterfaceContainer(_TypedContainer):
    """Holds named IPv4Interface attributes. Automatically available as Data0.ips."""
    _item_type = IPv4Interface
    _type_name = "IPv4Interface"


class _IPv4NetContainer(_TypedContainer):
    """Holds named IPv4Network attributes. Automatically available as Data0.nets."""
    _item_type = IPv4Network
    _type_name = "IPv4Network"


class _IPv6InterfaceContainer(_TypedContainer):
    """Holds named IPv6Interface attributes. Automatically available as Data0.ips6."""
    _item_type = IPv6Interface
    _type_name = "IPv6Interface"


class _IPv6NetContainer(_TypedContainer):
    """Holds named IPv6Network attributes. Automatically available as Data0.nets6."""
    _item_type = IPv6Network
    _type_name = "IPv6Network"


class _MacContainer(_TypedContainer):
    """Holds named EUI MAC address attributes. Automatically available as Data0.macs."""
    _item_type = EUI
    _type_name = "EUI"


class _ClassTable:
    """The classes registered under a type key (``module.QualName``), read as a mapping.

    Every lab file is imported under one module name, so the labs of two projects register their
    classes under the same keys, while the commands that evaluate several projects in one
    process (``eval-all``, ``eval-exam``, ``end-exam``) import one lab per project, each in a
    thread of its own.  A thread that is not the main one finds first the classes it registered
    itself, those of the lab it imported: an evaluation decodes its data with the classes of its
    own module, and what a lab keeps on its class (``compute_pre_generate``) is not shared with
    the evaluation of another project.  The main thread, and any thread for a key it did not
    register, read the last class registered in the process, as always (`of_process`, which is
    what ``_registry`` names).  The rule of `utils.lab_module` for the module itself."""

    def __init__(self):
        self.of_process = {}
        self._of_thread = threading.local()

    def register(self, key, cls):
        self.of_process[key] = cls
        if threading.current_thread() is not threading.main_thread():
            try:
                own = self._of_thread.classes
            except AttributeError:
                own = self._of_thread.classes = {}
            own[key] = cls

    def __contains__(self, key):
        return key in self.of_process       # (what a thread registered is there too)

    def __getitem__(self, key):
        own = getattr(self._of_thread, 'classes', None)
        if own is not None and key in own:
            return own[key]
        return self.of_process[key]


_flavor_classes = _ClassTable()
_data_classes = _ClassTable()


@dataclass
class Flavor0:
    """Base class for optional lab-parameterisation dataclasses.

    Subclass with ``@dataclass(slots=True)`` and declare your fields.  If the
    module defines ``flavor_form_at_startup = True``, the GUI renders the
    ``flavor_form`` string (containing ``@@{field:regex}@@`` markers) as a form
    before starting the lab.

    Named presets can be attached as class attributes, e.g.::

        Flavor.easy = Flavor(nb=1)

    and referenced on the CLI with ``--set-flavor-name easy``.

    Override :meth:`allowed_by_user` to restrict which values students may choose.
    """

    _registry = _flavor_classes.of_process

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        key = f"{cls.__module__}.{cls.__qualname__}"
        cls._type_key = key
        _flavor_classes.register(key, cls)

    def to_dict(self):
        """Serialise dataclass fields to a plain dict using :meth:`Data0._encode_value`."""
        return {f.name: Data0._encode_value(getattr(self, f.name)) for f in fields(self)}

    @classmethod
    def from_dict(cls, d):
        """Reconstruct a ``Flavor0`` instance from a dict produced by :meth:`to_dict`."""
        decoded = {k: Data0._decode_value(v) for k, v in d.items()}
        return cls(**decoded)  # type: ignore[call-arg]

    @classmethod
    def from_form_dict(cls, d: dict):
        """Build a Flavor from form field values (strings from text inputs, bools from
        submit buttons). Declared dataclass fields are coerced to their declared type.
        Extra keys in d (form fields not declared in the dataclass) are set as plain
        attributes on the instance so that allowed_by_user() can read them.
        """
        from typing import get_type_hints
        hints = get_type_hints(cls)
        declared = {f.name for f in fields(cls)}
        coerced = {}
        for f in fields(cls):
            v = d.get(f.name)
            if v is None:
                continue
            t = hints.get(f.name, str)
            if not isinstance(t, type) or isinstance(v, t):
                coerced[f.name] = v
            elif t == bool:
                coerced[f.name] = str(v).lower() in ('true', '1', 'yes')
            elif t == int:
                coerced[f.name] = int(v)
            elif t == float:
                coerced[f.name] = float(v)
            else:
                coerced[f.name] = str(v)
        obj = cls(**coerced)
        for k, v in d.items():
            if k not in declared:
                setattr(obj, k, v)
        return obj

    def allowed_by_user(self) -> Tuple[bool, str]:
        """Return ``(True, "")`` if the student may use this flavor; ``(False, reason)`` otherwise.

        Override in subclasses to restrict which values students can choose.
        """
        return True, ""


class Data0:
    """Base class for lab-specific parameter dataclasses.

    Subclass with ``@dataclass(slots=True)`` and declare your fields normally.
    Five dynamic containers are injected automatically into every instance by
    ``__post_init__`` (do not declare fields with these names):

    * ``self.ips``   — :class:`_IPv4InterfaceContainer`: named ``IPv4Interface`` values
    * ``self.nets``  — :class:`_IPv4NetContainer`: named ``IPv4Network`` values
    * ``self.ips6``  — :class:`_IPv6InterfaceContainer`: named ``IPv6Interface`` values
    * ``self.nets6`` — :class:`_IPv6NetContainer`: named ``IPv6Network`` values
    * ``self.macs``  — :class:`_MacContainer`: named ``EUI`` MAC-address values

    The class-level ``_registry`` maps ``"module.ClassName"`` keys to concrete
    subclasses so that ``from_dict``/``unpack``/``from_json`` can reconstruct the
    correct type from serialised data without knowing it in advance (in a thread that
    imported a lab of its own, the classes of that lab first: `_ClassTable`).

    Override ``generate(flavor=None)`` as a ``@classmethod`` to produce a fresh
    randomised instance.  The result is serialised to ``data.json`` at lab start
    and reloaded for each evaluation.
    """

    _registry = _data_classes.of_process
    _rng = random.Random()

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        key = f"{cls.__module__}.{cls.__qualname__}"
        cls._type_key = key
        _data_classes.register(key, cls)

    def __post_init__(self):
        """Inject ``ips``, ``nets``, ``ips6``, ``nets6``, ``macs``, and ``flavor`` into every instance.

        Called automatically by the dataclass ``__init__``.  Uses
        ``object.__setattr__`` so the injection works even when the subclass
        declares ``slots=True``.
        """
        # Inject ips/nets/flavor into __dict__ (available even with slots=True subclasses
        # because Data0 itself has no __slots__, so __dict__ is always inherited).
        object.__setattr__(self, 'ips', _IPv4InterfaceContainer())
        object.__setattr__(self, 'nets', _IPv4NetContainer())
        object.__setattr__(self, 'ips6', _IPv6InterfaceContainer())
        object.__setattr__(self, 'nets6', _IPv6NetContainer())
        object.__setattr__(self, 'macs', _MacContainer())
        object.__setattr__(self, 'flavor', None)
        object.__setattr__(self, '__flavor_name', None)
        object.__setattr__(self, '__current_srelab_file', None)

    # ---------------- lifecycle hooks ----------------
    @classmethod
    def compute_pre_generate(cls, flavor=None):
        """Hook called just before generate() and after JSON/msgpack deserialization.

        Override in a subclass to set class-level derived state from *flavor*.
        The default implementation is a no-op (fully retro-compatible).
        """
        pass

    def compute_post_generate(self):
        """Hook called after generate() and after JSON/msgpack deserialization.

        Override in a subclass to set instance-level derived state from data fields.
        The default implementation is a no-op (fully retro-compatible).
        """
        pass

    # ---------------- dict conversion ----------------
    def to_dict(self):
        """Serialise to a plain dict (JSON-safe).

        Dataclass fields are encoded via :meth:`_encode_value`.  ``ips``, ``nets``,
        ``ips6``, ``nets6`` and ``macs`` are stored as nested dicts of strings.  An
        attached ``Flavor`` is stored under the ``"flavor"`` key with its type key.
        """
        result = {}
        for f in fields(self):
            v = getattr(self, f.name)
            result[f.name] = self._encode_value(v)
        result['ips'] = self.ips.to_dict()
        result['nets'] = self.nets.to_dict()
        result[params.data_json_ips6_key] = self.ips6.to_dict()
        result[params.data_json_nets6_key] = self.nets6.to_dict()
        result['macs'] = self.macs.to_dict()
        if self.flavor is not None:
            result['flavor'] = {"__flavor_type__": self.flavor._type_key, "data": self.flavor.to_dict()}
        flavor_name = getattr(self, '__flavor_name', None)
        if flavor_name is not None:
            result['__flavor_name'] = flavor_name
        current_srelab_file = getattr(self, '__current_srelab_file', None)
        if current_srelab_file is not None:
            result['__current_srelab_file'] = current_srelab_file
        return result

    @classmethod
    def from_dict(cls, d):
        """Reconstruct a ``Data0`` instance from a plain dict produced by :meth:`to_dict`.

        The concrete subclass is resolved from ``d["__type__"]`` when *cls* is
        ``Data0`` itself; otherwise the calling class is used directly.
        Raises ``ValueError`` for unknown type keys.
        """
        d = dict(d)
        ips_data = d.pop('ips', {})
        nets_data = d.pop('nets', {})
        # files written before IPv6 support have no ips6/nets6 keys: empty containers
        ips6_data = d.pop(params.data_json_ips6_key, {})
        nets6_data = d.pop(params.data_json_nets6_key, {})
        macs_data = d.pop('macs', {})
        flavor_data = d.pop('flavor', None)
        flavor_name = d.pop('__flavor_name', None)
        current_srelab_file = d.pop('__current_srelab_file', None)
        decoded = {k: cls._decode_value(v) for k, v in d.items()}
        obj = cls(**decoded)
        for k, v in ips_data.items():
            setattr(obj.ips, k, IPv4Interface(v))
        for k, v in nets_data.items():
            setattr(obj.nets, k, IPv4Network(v))
        for k, v in ips6_data.items():
            setattr(obj.ips6, k, IPv6Interface(v))
        for k, v in nets6_data.items():
            setattr(obj.nets6, k, IPv6Network(v))
        for k, v in macs_data.items():
            setattr(obj.macs, k, EUI(v))
        if flavor_data is not None:
            flavor_key = flavor_data.get("__flavor_type__")
            if flavor_key not in _flavor_classes:
                raise ValueError(f"unknown Flavor0 type: {flavor_key!r}")
            flavor_cls = _flavor_classes[flavor_key]
            object.__setattr__(obj, 'flavor', flavor_cls.from_dict(flavor_data["data"]))
        object.__setattr__(obj, '__flavor_name', flavor_name)
        object.__setattr__(obj, '__current_srelab_file', current_srelab_file)
        return obj

    # ---------------- value encoding ----------------
    @staticmethod
    def _encode_value(v):
        """Encode a field value for JSON/msgpack storage.

        * ``IPv4Interface`` / ``IPv6Interface`` → ``{"__iface__": "..."}`` (checked before the
          addresses: an Interface *is* an Address, and ``ip_address()`` rejects a prefix)
        * ``IPv4Address`` / ``IPv6Address`` → ``{"__ip__": "..."}``
        * ``IPv4Network`` / ``IPv6Network`` → ``{"__net__": "..."}``
        * ``EUI`` → ``{"__mac__": "..."}``
        * nested ``Data0`` → ``{"__type__": "...", "data": {...}}``
        * all other values are returned unchanged.
        """
        if isinstance(v, (IPv4Interface, IPv6Interface)):
            return {params.data_json_iface_marker: str(v)}
        if isinstance(v, (IPv4Address, IPv6Address)):
            return {"__ip__": str(v)}
        if isinstance(v, (IPv4Network, IPv6Network)):
            return {"__net__": str(v)}
        if isinstance(v, EUI):
            return {params.data_json_mac_marker: str(v)}

        if isinstance(v, Data0):
            return {
                "__type__": v._type_key,
                "data": v.to_dict()
            }
        return v

    @staticmethod
    def _decode_value(v):
        """Decode a value produced by :meth:`_encode_value` back to its Python type."""
        if isinstance(v, dict):
            if params.data_json_iface_marker in v:
                return ip_interface(v[params.data_json_iface_marker])
            if "__ip__" in v:
                return ip_address(v["__ip__"])
            if "__net__" in v:
                return ip_network(v["__net__"])
            if params.data_json_mac_marker in v:
                return EUI(v[params.data_json_mac_marker])
            if "__type__" in v:
                type_key = v["__type__"]
                if type_key not in _data_classes:
                    raise ValueError(f"unknown Data0 type: {type_key!r}")
                return _data_classes[type_key].from_dict(v["data"])
        return v

    # ---------------- msgpack ----------------
    def pack(self):
        """Serialise to a msgpack binary blob (includes type key for polymorphic reload)."""
        return msgpack.packb(
            {
                "__type__": self._type_key,
                "data": self.to_dict()
            },
            use_bin_type=True
        )

    @classmethod
    def unpack(cls, blob):
        """Deserialise a msgpack blob produced by :meth:`pack`.  Raises ``ValueError`` for unknown types."""
        obj = msgpack.unpackb(blob, raw=False)
        type_key = obj.get("__type__")
        if type_key not in _data_classes:
            raise ValueError(f"unknown Data0 type: {type_key!r}")
        result = _data_classes[type_key].from_dict(obj["data"])
        type(result).compute_pre_generate(result.flavor)
        result.compute_post_generate()
        return result

    # ---------------- JSON ----------------
    def to_json(self):
        """Serialise to a JSON string (includes type key for polymorphic reload)."""
        return json.dumps({
            "__type__": self._type_key,
            "data": self.to_dict()
        })

    @classmethod
    def from_json(cls, s):
        """Deserialise a JSON string produced by :meth:`to_json`."""
        obj = json.loads(s)
        concrete = _data_classes[obj["__type__"]]
        result = concrete.from_dict(obj["data"])
        type(result).compute_pre_generate(result.flavor)
        result.compute_post_generate()
        return result

    @classmethod
    def load_from_json_file(cls, filename):
        """
        Load a Data0-derived object from a JSON file.
        The concrete class is resolved automatically.
        """

        path = Path(filename)
        with path.open("r", encoding="utf-8") as f:
            obj = json.load(f)
        concrete = _data_classes[obj["__type__"]]
        result = concrete.from_dict(obj["data"])
        type(result).compute_pre_generate(result.flavor)
        result.compute_post_generate()
        return result

    def save_to_json_file(self, filename):
        """Write the instance to *filename* as JSON, mode 0o600 (lab secrets stay private)."""
        path = Path(filename)
        fd = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600
        )
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "__type__": self._type_key,
                    "data": self.to_dict()
                },
                f,
                indent=2  # optional but operationally useful
            )


def sre_state(fn=None, *, user_allowed=False, description='', multi_pass=False):
    """Mark a ``NetScheme`` method as a state.

    Args:
        user_allowed: students may apply this state themselves (``sre state``).
        description:  label shown in the GUI.
        multi_pass:   re-run the state method before each step and once more after the
                      last one (``max_step + 1`` calls, like ``Grade.grade()``) so that
                      ``cmd()`` / ``host_cmd()`` return the real ``(output, code)`` of
                      commands executed at earlier steps (see
                      :meth:`NetScheme0.iter_state_steps`).  Default ``False``: the method
                      runs once and its ops are applied step by step; ``cmd()`` then always
                      returns its placeholder.
    """
    def decorator(f):
        f._is_sre_state = True
        f._sre_state_user_allowed = user_allowed
        f._sre_state_description = description
        f._sre_state_multi_pass = multi_pass
        return f

    if fn is not None:
        return decorator(fn)
    return decorator


class NetScheme0:
    """Base class for lab network topology definitions.

    Subclasses declare the topology as class-level dicts and implement state
    methods decorated with :func:`sre_state`.

    Class-level attributes:

    * ``_machine_specs`` — ``{name: {Machine kwargs}}`` — one entry per container.  A machine
      without ``image`` gets the module-level ``default_image`` of the lab, else
      ``params.default_docker_image``.
    * ``_network_specs`` — ``{net_name: {Network kwargs}}`` — optional: display hints
      (``color``, ``shape``) and type of switch (``mode``: ``'hub'`` by default, ``'switch'`` or
      ``'managed'``; for a managed switch ``allow_connection`` and ``vlans``, see :class:`Network`).
    * ``_topology``      — ``{net_name: [machine, ...]}`` or ``{net_name: {machine: iface}}``
      — which machines connect to each network and on which interface.

    If any of these three attributes is not defined in the subclass (neither as a class
    variable nor as a property), the corresponding attribute is read from ``data``
    (``data.topology``, ``data.machine_specs``, ``data.network_specs``).
    Explicit subclass definitions always take precedence.

    Instance attributes set by ``__init__``:

    * ``self.data`` — the ``Data0`` instance for this lab run.
    * ``self.informations`` — Markdown text shown in the Informations tab (set this in ``__init__``).
    * Named machine and network objects (e.g. ``self.router``, ``self.lan``).

    The ``initial`` state method is always called at ``sre start``.  Additional
    states are applied with ``sre state <lab> <state_name>``.
    """

    _machine_specs = {}
    _network_specs = {}  # {net_name: {'color': ..., 'mode': ...}} — optional Network kwargs
    _topology = {}  # {net_name: [m, ...] or {m: iface, ...}} — mixed allowed

    def _resolve_spec(self, attr: str, data_attr: str):
        """Return the topology/spec dict for *attr*.

        Resolution order:
        1. If the concrete subclass (or any class before ``NetScheme0`` in the MRO)
           defines *attr* as a class variable or property, return that value.
        2. Otherwise look for *data_attr* on ``self.data`` (checks instance attributes
           first, then class-level attributes set e.g. by ``compute_pre_generate``).
        3. If neither source provides the attribute, return the ``NetScheme0`` default
           (an empty dict), which is equivalent to "no topology/specs defined".
        """
        for cls in type(self).__mro__:
            if cls is NetScheme0:
                break
            if attr in cls.__dict__:
                return getattr(self, attr)
        return getattr(self.data, data_attr, getattr(NetScheme0, attr))

    def __init__(self, data, running_lab_name, lab_hash=None):
        """Build all ``Machine``, ``Network``, and ``NetAdapter`` objects from the class-level specs.

        Args:
            data: a ``Data0`` instance containing lab-specific parameters.
            running_lab_name: the runtime identifier ``{ts}@@@{lab}@@@{user}``.
            lab_hash: optional Kathara lab hash (resolved lazily if omitted).
        """
        self.data = data
        self.running_lab_name = running_lab_name
        # the container engine of the project: set by what creates it (`sre start`, `restore`),
        # else read from the record of the project the first time the engine is asked
        self.engine_name = None
        self.debug_project = os.path.exists(params.debug_project_marker_filename(running_lab_name))
        self.instructor_mode = os.path.exists(params.instructor_mode_marker_filename(running_lab_name))
        # instructor() texts of the lab's __init__ and grade() are kept for the projects of the
        # instructor: instructor mode, or debug project
        self.instructor_texts = self.debug_project or self.instructor_mode
        set_instructor_context(self.instructor_texts)
        # operations log (GUI "Log" tab), opened on first write: `sre state` / `sre eval` of a debug
        # project, `sre state` only of an instructor-mode project
        self.ops_log = OperationsLog(running_lab_name, enabled=self.debug_project or self.instructor_mode,
                                     log_evaluations=self.debug_project)
        self.lab_name = params.get_lab_name_from_running_lab_name(running_lab_name)
        self.lab_hash = lab_hash
        self.current_srelab_file = params.get_current_srelab_file_from_running_lab_name(running_lab_name)
        self.informations = ""

        _machine_specs = self._resolve_spec('_machine_specs', 'machine_specs')
        _network_specs = self._resolve_spec('_network_specs', 'network_specs')
        _topology = self._resolve_spec('_topology', 'topology')

        # module-level `default_image` of the lab: the image of the machines without one (a lab kept on
        # Debian 12 by scripts/keep-images-debian12 sets it to sre_docker_image("base12"))
        default_image = getattr(_lab_module(), 'default_image', params.default_docker_image)
        for name, parameters in _machine_specs.items():
            if 'image' not in parameters:
                parameters = {**parameters, 'image': default_image}  # the class-level spec stays as it is
            setattr(self, name, Machine(name=name, **parameters))

        # Create networks from _network_specs (with optional color), then remaining from _topology
        for name, parameters in _network_specs.items():
            setattr(self, name, Network(name=name, **parameters))

        for net_name in _topology:
            if not hasattr(self, net_name):
                setattr(self, net_name, Network(name=net_name))

        # Create NetAdapters from _topology.
        # Each value is either a list (auto interface) or a dict {machine: iface_spec}.
        # iface_spec can be: None (auto), an int, or a (int, mac) tuple.
        # Interface auto-assignment counts prior connections per machine across all networks.
        _iface_counter: dict[str, int] = {}
        for net_name, machines in _topology.items():
            net = getattr(self, net_name)
            if isinstance(machines, dict):
                items = machines.items()
            else:
                items = ((m, None) for m in machines)
            for mname, iface_spec in items:
                machine = getattr(self, mname)
                if isinstance(iface_spec, tuple):
                    iface, mac = iface_spec
                else:
                    iface, mac = iface_spec, None
                if iface is None:
                    iface = _iface_counter.get(mname, 0)
                _iface_counter[mname] = max(_iface_counter.get(mname, 0), iface) + 1
                NetAdapter(network=net, machine=machine, interface=iface, mac=mac)

        # a cable or a cable-hub is drawn as a line between its two visible machines (a network
        # nothing is plugged into is left alone, as everywhere else)
        for net in list(self.get_networks()):
            if net.is_cable() and net.net_adapters:
                visible = [m for m in net.get_machines() if not m.hidden]
                if len(visible) != 2:
                    raise ValueError(f"network '{net.name}': a {net.mode} joins two visible machines, "
                                     f"{len(visible)} {'is' if len(visible) == 1 else 'are'} plugged into it")
                hidden = [m.name for m in net.get_machines() if m.hidden]
                if hidden and net.has_link_state():
                    raise ValueError(f"network '{net.name}': a {net.mode} has two ends and nothing else, the hidden "
                                     f"{', '.join(hidden)} cannot be plugged into it "
                                     f"('{params.network_mode_cable_hub}' takes hidden machines)")

        # VLANs of the ports of the managed switches (`vlans` of their _network_specs entry)
        for net in list(self.get_networks()):
            for mname, spec in net.vlans.items():
                machine = self.get_machine(mname)
                adapter = net.net_adapters.get(machine) if machine is not None else None
                if adapter is None:
                    raise ValueError(f"network '{net.name}': 'vlans' names '{mname}', "
                                     f"which is not a machine of this network")
                adapter.vlan, adapter.tagged_vlans = parse_port_vlans(
                    spec, f"network '{net.name}', machine '{mname}'")

        self._ops: dict[int, dict[str, list]] = {}  # step → machine → [_CmdOp | _FileOp, ...]
        self._host_ops: dict[int, list] = {}  # step → [_HostCmdOp | _HostCallbackOp | _SwitchCmdOp, ...]
        self.reset_state_results()

        self.net_config = None

    def reset_state_results(self):
        """Forget every command result and pass counter (called before a state is applied)."""
        self.step = 0  # number of steps already applied
        self.max_step = 1
        self._multi_pass = False  # True while iter_state_steps() runs a multi_pass state
        self._cmd_results = {}  # (machine, step) -> {(command, timeout): (output, code)}
        self._host_cmd_results = {}  # step -> {(command, timeout): (output, code)}
        self._allow_errors_in_cmds = {}  # (machine, step, command, timeout) -> True
        self._allow_errors_in_host_cmds = {}  # (step, command, timeout) -> True
        self._switch_cmd_results = {}  # step -> {(network, command): (output, code)}
        self._allow_errors_in_switch_cmds = {}  # (step, network, command) -> True
        self._once_cache = {}

    def once(self, key, factory):
        """Return a value computed once per state application, whatever the number of passes.

        In a ``multi_pass`` state the state method runs several times; anything drawn at
        random or mutated later (e.g. a dict filled by a ``host_callback``) must stay the
        same object across passes.  ``once(key, factory)`` calls ``factory()`` the first
        time *key* is seen and returns the cached value afterwards.
        """
        if key not in self._once_cache:
            self._once_cache[key] = factory()
        return self._once_cache[key]

    def _log_op(self, step, message):
        """Debug-print a registered op once: on every call in single-pass mode, only in the
        pass right before its step is applied in multi-pass mode."""
        if not SRE.args.debug:
            return
        if self._multi_pass and step != self.step + 1:
            return
        print(f"[state] {message}", file=sys.stderr)

    def host_interfaces_from_topology(self) -> dict:
        """Return {machine_name: [net_name, ...]} derived from the resolved topology."""
        topology = self._resolve_spec('_topology', 'topology')
        result = {}
        for net_name, machines in topology.items():
            names = machines.keys() if isinstance(machines, dict) else machines
            for mname in names:
                result.setdefault(mname, []).append(net_name)
        return result

    @sre_state(user_allowed=False)
    def initial(self):
        pass

    @sre_state(user_allowed=False)
    def save(self):
        """Lifecycle state applied by ``sre save`` just before the container
        filesystems are captured (e.g. flush a database to disk).  Empty by default."""
        pass

    @sre_state(user_allowed=False)
    def restore(self):
        """Lifecycle state applied by ``sre restore`` on the new instance right after
        the containers have been redeployed from the saved filesystems.  Only files are
        restored, not processes: relaunch here the daemons that ``initial()`` started
        with ``cmd()``.  Empty by default."""
        pass

    @classmethod
    def get_state_methods(cls):
        """Return a sorted list of all ``@sre_state``-decorated method names in this class hierarchy."""
        names = set()
        for klass in cls.__mro__:
            for name, fn in klass.__dict__.items():
                if callable(fn) and getattr(fn, '_is_sre_state', False):
                    names.add(name)
        return sorted(names)

    @classmethod
    def is_state_user_allowed(cls, state):
        """Return ``True`` if *state* was decorated with ``@sre_state(user_allowed=True)``."""
        for klass in cls.__mro__:
            fn = klass.__dict__.get(state)
            if fn is not None and getattr(fn, '_is_sre_state', False):
                return getattr(fn, '_sre_state_user_allowed', False)
        return False

    @classmethod
    def is_state_multi_pass(cls, state):
        """Return ``True`` if *state* was decorated with ``@sre_state(multi_pass=True)``."""
        for klass in cls.__mro__:
            fn = klass.__dict__.get(state)
            if fn is not None and getattr(fn, '_is_sre_state', False):
                return getattr(fn, '_sre_state_multi_pass', False)
        return False

    @classmethod
    def get_user_allowed_states(cls):
        """Return ``{state_name: description}`` for all user-allowed states."""
        result = {}
        for state in cls.get_state_methods():
            for klass in cls.__mro__:
                fn = klass.__dict__.get(state)
                if fn is not None and getattr(fn, '_is_sre_state', False):
                    if getattr(fn, '_sre_state_user_allowed', False):
                        result[state] = getattr(fn, '_sre_state_description', '')
                    break
        return result

    def get_data(self):
        return self.data

    def get_machine(self, machine_name):
        """Return the :class:`Machine` with *machine_name*, or ``None`` if not found."""
        if not hasattr(self, machine_name):
            return None
        machine = getattr(self, machine_name)
        if not isinstance(machine, Machine):
            return None
        return machine

    def get_network(self, network_name):
        """Return the :class:`Network` with *network_name*, or ``None`` if not found."""
        if not hasattr(self, network_name):
            return None
        machine = getattr(self, network_name)
        if not isinstance(machine, Network):
            return None
        return machine

    def get_machines(self):
        for _, value in self.__dict__.items():
            if isinstance(value, Machine):
                yield value

    def get_machine_names(self):
        return [m.name for m in self.get_machines()]

    def has_privileged_machines(self):
        return any(m.privileged for m in self.get_machines())

    def get_images(self) -> dict:
        """The image of each machine of the lab, the hidden ones included: ``{machine name: image}``."""
        return {m.name: m.image for m in self.get_machines()}

    def get_weight(self):
        """The weight of the lab as its machines give it: the sum of their weights
        (``Machine.get_weight``), the hidden ones included (they are containers like the
        others); a machine reachable under two attributes counts once."""
        machines = {id(m): m for m in self.get_machines()}
        return sum(m.get_weight() for m in machines.values())

    def get_accessible_machine_names(self):
        return [m.name for m in self.get_machines()
                if not m.hidden and m.allow_connection]

    def get_visible_machine_names(self):
        return [m.name for m in self.get_visibles_machines()]

    def get_visibles_machines(self):
        for _, value in self.__dict__.items():
            if isinstance(value, Machine):
                if not value.hidden:
                    yield value

    def get_networks(self):
        for _, value in self.__dict__.items():
            if isinstance(value, Network):
                yield value

    def get_visible_networks(self):
        """Networks with at least one machine that is not hidden: the ones a student sees."""
        for net in self.get_networks():
            if any(not m.hidden for m in net.get_machines()):
                yield net

    def get_topology(self):
        return self._resolve_spec('_topology', 'topology')

    def get_machine_specs(self):
        return self._resolve_spec('_machine_specs', 'machine_specs')

    def get_network_specs(self):
        return self._resolve_spec('_network_specs', 'network_specs')

    def cmd(self, machine, command, step=1, timeout: int = params.default_state_cmd_timeout,
            default_value='', default_code: int = 0, allow_error: bool = False):
        """Register a shell command to execute inside *machine*'s container at *step*.

        Returns ``(output, exit_code)``.  The command runs under ``sh`` through
        ``exetests.py`` with *timeout* seconds (``0`` = no timeout; ``-1`` is returned
        as exit code on timeout).  Until the command has run the placeholder
        ``(default_value, default_code)`` is returned; the real result is only visible
        in a ``@sre_state(multi_pass=True)`` state, from the next call of the state
        method on (its final call sees every result).  A non-zero exit code is reported
        on stderr unless *allow_error* is set.
        """
        if self.max_step < step:
            self.max_step = step
        self._log_op(step, f"[{machine}] CMD (step={step}, timeout={timeout}): {command}")
        self._ops.setdefault(step, {}).setdefault(machine, []).append(_CmdOp(command, timeout))
        if allow_error:
            self._allow_errors_in_cmds[(machine, step, command, timeout)] = True
        results = self._cmd_results.setdefault((machine, step), {})
        if (command, timeout) not in results:
            results[(command, timeout)] = (default_value, default_code)
        return results[(command, timeout)]

    def host_cmd(self, command, step=1, timeout: int = params.default_state_cmd_timeout,
                 default_value='', default_code: int = 0, allow_error: bool = False):
        """Register a shell command to execute on the **host** (not inside a container) at *step*.

        Same contract as :meth:`cmd` (returns ``(stdout, exit_code)``, placeholder until the
        command has run).  Requires ``params.execute_commands_on_host`` to be enabled; aborts
        otherwise.
        """
        if params.execute_commands_on_host is False:
            sys.exit("host_cmd() is disabled by params.execute_commands_on_host")
        if self.max_step < step:
            self.max_step = step
        self._log_op(step, f"HOST_CMD (step={step}, timeout={timeout}): {command}")
        self._host_ops.setdefault(step, []).append(_HostCmdOp(command, timeout))
        if allow_error:
            self._allow_errors_in_host_cmds[(step, command, timeout)] = True
        results = self._host_cmd_results.setdefault(step, {})
        if (command, timeout) not in results:
            results[(command, timeout)] = (default_value, default_code)
        return results[(command, timeout)]

    def record_cmd_result(self, machine, step, command, timeout, output, code):
        """Store the result of a container command run at *step* (called by ``sre state``)."""
        self._cmd_results.setdefault((machine, step), {})[(command, timeout)] = (output, code)

    def record_host_cmd_result(self, step, command, timeout, output, code):
        """Store the result of a host command run at *step* (called by ``sre state``)."""
        self._host_cmd_results.setdefault(step, {})[(command, timeout)] = (output, code)

    def is_cmd_error_allowed(self, machine, step, command, timeout):
        return self._allow_errors_in_cmds.get((machine, step, command, timeout), False)

    def is_host_cmd_error_allowed(self, step, command, timeout):
        return self._allow_errors_in_host_cmds.get((step, command, timeout), False)

    def switch_cmd(self, network, command, step=1, default_value='', default_code: int = 0,
                   allow_error: bool = False):
        """Register a command of the management console of the managed switch *network* at *step*.

        *network* is the name of a network declared with ``'mode': 'managed'`` in
        ``_network_specs``; *command* is one line of the ``vde_switch`` console, e.g.
        ``vlan/create 10``.  A word ``@machine`` stands for the number of the port *machine* is
        plugged into: ``port/setvlan @pc1 10``.

        Same contract as :meth:`host_cmd`: returns ``(output, code)``, the placeholder
        ``(default_value, default_code)`` until the command has run.  *code* is ``0``, the error
        number given by the switch (e.g. ``17``: the VLAN already exists) or ``-2`` when the
        command could not be run at all.  A non-zero code is reported on stderr unless
        *allow_error* is set.  The switch commands of a step run with its host operations, in
        registration order, before the operations on the containers.
        """
        net = self.get_network(network)
        if net is None or not net.is_managed():
            raise ValueError(f"switch_cmd(): '{network}' is not a managed switch of this lab")
        if self.max_step < step:
            self.max_step = step
        self._log_op(step, f"[switch {network}] CMD (step={step}): {command}")
        self._host_ops.setdefault(step, []).append(_SwitchCmdOp(network, command))
        if allow_error:
            self._allow_errors_in_switch_cmds[(step, network, command)] = True
        results = self._switch_cmd_results.setdefault(step, {})
        if (network, command) not in results:
            results[(network, command)] = (default_value, default_code)
        return results[(network, command)]

    def record_switch_cmd_result(self, step, network, command, output, code):
        """Store the result of a switch command run at *step* (called by ``sre state``)."""
        self._switch_cmd_results.setdefault(step, {})[(network, command)] = (output, code)

    def is_switch_cmd_error_allowed(self, step, network, command):
        return self._allow_errors_in_switch_cmds.get((step, network, command), False)

    def host_callback(self, callback, step=1):
        """Register a Python callable to invoke on the host at *step* (called with no arguments)."""
        self._log_op(step, f"HOST_CALLBACK (step={step}): {getattr(callback, '__name__', repr(callback))}")
        self._host_ops.setdefault(step, []).append(_HostCallbackOp(callback))

    def cp_from_host(self, src: str, machine: str, dest: str, owner: str = "root:root", permissions: int = None,
                     mtime: float = None, step=1):
        """Register a file copy from the host into *machine*'s container at *step*.

        *src* may be relative (resolved against ``params.files_dir``).
        *dest* is the absolute path inside the container.
        """
        orig_path = Path(src)
        if not orig_path.is_absolute():
            orig_path = Path(params.files_dir(self.running_lab_name)) / orig_path
        self._log_op(step, f"[{machine}] CP (step={step}): {orig_path} -> {dest} (owner={owner})")
        self._ops.setdefault(step, {}).setdefault(machine, []).append(
            _CpFromHostOp(orig_path, dest, permissions, owner, mtime)
        )

    def cp_to_host(self, machine: str, path: str, dest: str, permissions: int = None, step=1):
        """Copy file `path` from `machine` to the host files_dir.

        Args:
            machine:     container name
            path:        absolute path of the file inside the container
            dest:        relative destination path inside params.files_dir(running_lab_name)
            permissions: file mode to apply on the host copy (default: None, leave as written)
            step:        execution step (default 1)
        """
        files_dir = Path(params.files_dir(self.running_lab_name)).resolve()
        dest_path = (files_dir / dest).resolve()
        if not dest_path.is_relative_to(files_dir):
            error_quit(f"cp_to_host: dest '{dest}' is outside files_dir '{files_dir}'")
        self._log_op(step, f"[{machine}] CP_TO_HOST (step={step}): {path} -> {dest_path}")
        self._ops.setdefault(step, {}).setdefault(machine, []).append(
            _CpToHostOp(path, str(dest_path), permissions)
        )

    def file(self, machine, filename, content, permissions=0o644, owner="root:root", mtime=None, step=1):
        """Register a file to create/overwrite on `machine` during the current state.

        Args:
            machine:     machine name (str)
            filename:    absolute path inside the container (e.g. "/etc/myconfig")
            content:     file content (str or bytes)
            permissions: octal mode (default 0o644)
            owner:       "user:group" string (default "root:root")
            mtime:       modification time as a Unix timestamp (float); defaults to now
            step:        execution step (default 1); higher steps run after lower ones
        """
        import time as _time
        raw = content.encode() if isinstance(content, str) else content
        self._log_op(step, f"[{machine}] FILE (step={step}): {filename} "
                           f"(permissions={permissions:#o}, owner={owner}, size={len(raw)}B)")
        self._ops.setdefault(step, {}).setdefault(machine, []).append(
            _FileOp(filename, raw, permissions, owner, mtime if mtime is not None else _time.time())
        )

    def append_to_file(self, machine, filename, content, permissions=None, owner=None, mtime=None, step=1):
        """Append content to a file on `machine`; create the file if it does not exist.

        Args:
            machine:     machine name (str)
            filename:    absolute path inside the container (e.g. "/etc/hosts")
            content:     content to append (str or bytes)
            permissions: octal mode to set after appending (default: leave unchanged)
            owner:       "user:group" to set after appending (default: leave unchanged)
            mtime:       modification time as a Unix timestamp (default: leave unchanged)
            step:        execution step (default 1); higher steps run after lower ones
        """
        raw = content.encode() if isinstance(content, str) else content
        self._log_op(step, f"[{machine}] APPEND (step={step}): {filename} (size={len(raw)}B)")
        self._ops.setdefault(step, {}).setdefault(machine, []).append(
            _AppendOp(filename, raw, permissions, owner, mtime)
        )

    def idempotent_append_to_file(self, machine, filename, content, permissions=None, owner=None, mtime=None, step=1):
        """Append content to a file on `machine` only if the file does not already end with it.

        Idempotent version of append_to_file: safe to call multiple times — the content
        is appended at most once per application.  If permissions, owner, or mtime are
        provided they are applied regardless of whether content was appended.

        Args:
            machine:     machine name (str)
            filename:    absolute path inside the container (e.g. "/etc/hosts")
            content:     content to append (str or bytes)
            permissions: octal mode to set after the check (default: leave unchanged)
            owner:       "user:group" to set after the check (default: leave unchanged)
            mtime:       modification time as a Unix timestamp (default: leave unchanged)
            step:        execution step (default 1); higher steps run after lower ones
        """
        raw = content.encode() if isinstance(content, str) else content
        self._log_op(step, f"[{machine}] IDEMPOTENT_APPEND (step={step}): {filename} (size={len(raw)}B)")
        self._ops.setdefault(step, {}).setdefault(machine, []).append(
            _IdempotentAppendOp(filename, raw, permissions, owner, mtime)
        )

    def compute_state_ops(self, state):
        self._ops = {}
        self._host_ops = {}
        if not hasattr(self, state):
            error_quit(f"state method {state} does not exist")
        method = getattr(self, state)
        if not callable(method):
            error_quit(f"state method {state} not callable")
        try:
            method()
        except Exception as e:
            error_quit(f"error during {state} execution: {e}")
        self.max_step = max([self.max_step, *self._ops, *self._host_ops])
        return self._ops, self._host_ops

    def iter_state_steps(self, state):
        """Yield ``(step, {machine: [ops]}, [host_ops])`` for every step of *state*, in order.

        Single-pass state (default): the state method is called once and its ops are
        yielded step by step.

        ``@sre_state(multi_pass=True)``: the state method is called again before each
        step, so ``cmd()`` / ``host_cmd()`` calls registered at earlier steps return their
        real ``(output, code)``.  The method runs ``max_step + 1`` times, like
        ``Grade.grade()`` in ``run_tests()``: the call that registers the ops of step N+1
        sees the results of steps 1..N, and a final call after the last step sees every
        result.  If that final call registers a new, higher step the loop goes on with it.
        Ops re-registered for an already applied step are ignored.

        The caller applies the yielded ops and records command results with
        :meth:`record_cmd_result` / :meth:`record_host_cmd_result` before asking for the next
        step.
        """
        self.reset_state_results()
        self._multi_pass = type(self).is_state_multi_pass(state)
        if not self._multi_pass:
            ops_by_step, host_ops_by_step = self.compute_state_ops(state)
            for step in sorted(set(ops_by_step) | set(host_ops_by_step)):
                self.step = step
                yield step, ops_by_step.get(step, {}), host_ops_by_step.get(step, [])
            return
        while True:
            ops_by_step, host_ops_by_step = self.compute_state_ops(state)  # may bump self.max_step
            if self.step >= self.max_step:
                break  # final pass: every result was visible, nothing left to apply
            self.step += 1
            yield self.step, ops_by_step.get(self.step, {}), host_ops_by_step.get(self.step, [])

    def machine_ipv6_enabled(self, machine):
        """Effective IPv6 flag of *machine*: ``Machine(ipv6=True/False)`` wins, else the module-level
        ``ipv6`` lab option (:func:`lab_ipv6_default`).  ``None`` = not specified (Kathara's own
        ``enable_ipv6`` setting applies, ``False`` by default)."""
        if machine.ipv6 is not None:
            return bool(machine.ipv6)
        default = lab_ipv6_default()
        return None if default is None else bool(default)

    def get_engine_name(self) -> str:
        """The name of the container engine of this project: the one `sre start` / `sre restore`
        chose (`engine_name`), else the one the project records, else the default engine of the
        host (`engine_name_of_project`)."""
        if self.engine_name is None:
            self.engine_name = engine_name_of_project(self.running_lab_name)
        return self.engine_name

    @property
    def engine(self):
        """The container engine of this project (`get_engine_name`).  Never asked for a lab that
        is only checked."""
        return get_engine(self.get_engine_name())

    def get_new_lab_from_scheme(self):
        engine = self.engine
        lab = engine.new_lab(self.running_lab_name)
        # Type of switch of the networks.  Nothing is said about a hub, so that a lab with hubs
        # only makes the same Kathara calls as before (it also runs with a Kathara or a network
        # plugin that knows no switch mode).  A cable-hub is a hub for the engine, and so is a
        # cable until the engine has been asked whether it can make one, right before the
        # deployment (`command.start.set_cables`).
        for net in self.get_networks():
            if net.is_hub() or net.has_link_state() or not net.net_adapters:
                continue
            try:
                engine.set_network_mode(lab, net.name, net.mode)
            except SwitchModesUnsupported as e:
                error_quit(f"network '{net.name}': {e}")
        abb_lab_name = params.get_abbreviated_lab_name_from_running_lab_name(self.running_lab_name)
        _used_ports: set = set()
        xauth_cookie = _resolve_xauth_cookie()
        x11_display = _resolve_x11_display()
        for m in self.get_machines():
            m.ports = [_resolve_port(p, _used_ports) for p in m.ports]
            m.envs[f"{params.sre_name_env_variable}={abb_lab_name}"] = True
            if m.x11_host:
                m.envs[f"{params.sre_host_ip_env_variable}={params.sre_host_ip}"] = True
                if xauth_cookie:
                    m.envs[f"{params.sre_xauth_cookie_env_variable}={xauth_cookie}"] = True
                if x11_display:
                    m.envs[f"{params.sre_display_env_variable}={params.sre_host_ip}:{x11_display}"] = True
            volumes = []
            if len(m.volumes) > 0:
                has_private_volume = False
                for v in m.volumes:
                    if len(v) > 3 and v[3] == 'private':
                        has_private_volume = True
                        break

                if has_private_volume and params.disable_volume_mount_on_root_partition:
                    private_mount_dir = self.get_private_mount_dir()
                    p = Path(private_mount_dir)
                    while not p.exists():
                        p = p.parent
                    if os.stat(p).st_dev == os.stat('/').st_dev:
                        error_quit(
                            f"Machine '{m.name}': private mount dir '{private_mount_dir}' is on the root partition (disable_volume_mount_on_root_partition=True)")

                for v in m.volumes:
                    base = None
                    if len(v) > 3 and v[3] == 'private':
                        if v[0].startswith('/'):
                            error_quit(f"volume {v[0]} is private and have an absolute path")
                        base = str(self.get_private_mount_dir())
                    elif v[0].startswith('/'):
                        v_host = v[0]
                    else:
                        base = str(self.get_user_public_dir())
                    if base is not None:
                        try:
                            v_host = prepare_volume_directory(base, v[0])
                        except OSError as e:
                            error_quit(f"Machine '{m.name}': the directory of its volume '{v[0]}' cannot be "
                                       f"used: {e.strerror or e}")
                    if v[2] not in ['rw', 'ro']:
                        error_quit(f"volume mode {v[2]} not supported (only rw and ro)")

                    volumes.append(f"{v_host}|{v[1]}|{v[2]}")
            machine_kwargs = dict(exec_commands=m.exec_commands,
                                  sysctls=m.sysctls,
                                  envs=m.envs,
                                  ports=m.ports,
                                  ulimits=m.ulimits,
                                  volumes=volumes,
                                  shell=m.kathara_shell,
                                  image=m.image,
                                  bridged=m.bridged,
                                  privileged=m.privileged,
                                  entrypoint=m.entrypoint,
                                  )
            # Kathara disables IPv6 in the container unless its `ipv6` meta is true; only say
            # something when the lab did (module-level `ipv6` option or Machine(ipv6=...)).
            ipv6 = self.machine_ipv6_enabled(m)
            if ipv6 is not None:
                machine_kwargs['ipv6'] = ipv6
            try:
                engine.add_machine(lab, m.name, **machine_kwargs)
            except EngineError as e:
                error_quit(f"machine '{m.name}': {e}")
            for net, netAdapter in m.net_adapters.items():
                # the VLANs of a port of a managed switch, when the lab declared some
                engine.connect_machine(lab, m.name, net.name, interface=netAdapter.interface,
                                       mac=str(netAdapter.mac).replace('-',
                                                                       ':').lower() if netAdapter.mac is not None else None,
                                       vlan=netAdapter.vlan, tagged_vlans=netAdapter.tagged_vlans)
        self.lab_hash = lab.hash
        return lab

    def get_lab_hash(self):
        if self.lab_hash is None:
            self.lab_hash = self.engine.lab_hash(self.running_lab_name)
        return self.lab_hash

    def get_lab_from_kathara(self):
        lab_hash = self.get_lab_hash()
        return self.engine.get_lab(lab_hash)

    def get_public_lab_dir(self):
        return params.public_lab_dir(self.running_lab_name)

    def get_private_lab_dir(self):
        return params.private_lab_dir(self.running_lab_name)

    def get_files_dir(self):
        return params.files_dir(self.running_lab_name)

    def get_private_mount_dir(self):
        return params.private_mount_dir(self.running_lab_name)

    def get_user_public_dir(self):
        try:
            return Path(params.link_to_user_public_dir(self.running_lab_name)).readlink()
        except OSError:
            return Path(params.link_to_user_public_dir(self.running_lab_name))

    def get_shared_dir(self):
        return f"{self.get_user_public_dir()}/{params.shared_dir_name}"

    def answers_dir(self):
        return params.answers_dir(self.running_lab_name)

    def answers_file(self):
        return params.answers_filename(self.running_lab_name)


class NetAdapter:
    def __init__(self, network, machine, interface, mac=None, addresses=None):
        if addresses is None:
            addresses = []
        if not isinstance(machine, Machine):
            raise ValueError("machine must an object of class Machine")
        if not isinstance(network, Network):
            raise ValueError("network must be an instance of Network")
        if mac is not None:
            first_byte = int(str(mac).replace('-', ':').split(':')[0], 16)
            if first_byte & 1:
                raise ValueError(
                    f"MAC address {mac} on machine '{machine.name}': "
                    f"multicast bit (LSB of first byte) is set — use a unicast address "
                    f"(first byte must be even, e.g. replace '{hex(first_byte)}' with '{hex(first_byte & 0xfe)}')."
                )
        self.network = network
        self.machine = machine
        self.interface = interface
        self.mac = mac
        self.addresses = addresses
        # port of a managed switch (`vlans` of the network): VLAN of the untagged frames, VLANs
        # exchanged tagged; None / [] = default VLAN of the switch
        self.vlan = None
        self.tagged_vlans = []
        machine.net_adapters[network] = self
        network.net_adapters[machine] = self

    def switch_port_label(self) -> str:
        """Name of this interface on the port of a managed switch (``port/print``): ``m1:eth0``."""
        return f"{self.machine.name}:eth{self.interface}"


def _check_vlan_id(value, where):
    if type(value) is not int or not params.min_vlan_id <= value <= params.max_vlan_id:
        raise ValueError(f"{where}: VLAN {value!r} is invalid (an integer between {params.min_vlan_id} "
                         f"and {params.max_vlan_id} is expected)")
    return value


def parse_port_vlans(spec, where: str) -> tuple:
    """``(vlan, tagged_vlans)`` of one entry of the ``vlans`` dict of a managed network.

    An int is an access port (VLAN of its untagged frames), a list / tuple / set a trunk port
    (VLANs exchanged tagged), a dict ``{'vlan': 1, 'trunk': [10, 20]}`` gives both (native VLAN
    and tagged VLANs).  *where* starts the message of the ``ValueError`` raised on a bad entry.
    """
    if isinstance(spec, dict):
        unknown = sorted(set(spec) - {'vlan', 'trunk'})
        if unknown:
            raise ValueError(f"{where}: unknown key(s) {', '.join(map(repr, unknown))} "
                             f"('vlan' and 'trunk' are expected)")
        vlan, tagged = spec.get('vlan'), spec.get('trunk')
    elif isinstance(spec, (list, tuple, set, frozenset)):
        vlan, tagged = None, spec
    else:
        vlan, tagged = spec, None
    if tagged is None:
        tagged = []
    elif not isinstance(tagged, (list, tuple, set, frozenset)):
        tagged = [tagged]
    if vlan is not None:
        _check_vlan_id(vlan, where)
    tagged = sorted({_check_vlan_id(v, where) for v in tagged})
    if vlan is None and not tagged:
        raise ValueError(f"{where}: no VLAN given")
    if vlan in tagged:
        raise ValueError(f"{where}: VLAN {vlan} cannot be both untagged and tagged")
    return vlan, tagged


class Network:
    """One network of the lab (built from a ``NetScheme._network_specs`` entry, or from its
    ``_topology`` key alone).

    * ``color`` / ``shape``: display hints of the schema.
    * ``mode``: the type of switch the machines are plugged into: ``'hub'`` (default, every frame
      goes to every machine), ``'switch'`` (it learns the MAC addresses), ``'managed'`` (a
      switch with VLANs and a management console), ``'cable'`` (exactly two machines, both
      visible, joined as by a real cable: an interface loses its carrier when the interface at
      the other end is down) or ``'cable-hub'`` (a hub with exactly two visible machines and any
      number of hidden ones: no link state).  The students see the last two as one line between
      the two machines.
    * ``allow_connection``: students may open the console of a managed switch (``sre connect``,
      *Connect* button of the Networks tab).  ``True`` by default.
    * ``vlans``: ports of a managed switch, by machine: ``{'pc1': 10}`` (access port),
      ``{'r1': [10, 20]}`` (trunk), ``{'r2': {'vlan': 1, 'trunk': [10, 20]}}`` (native VLAN and
      trunk).  A machine that is not named stays in the default VLAN of the switch.
    """

    def __init__(self, name, color=None, shape=None, mode=None, allow_connection=True, vlans=None):
        if mode is None:
            mode = params.default_network_mode
        if mode not in params.network_modes:
            raise ValueError(f"network '{name}': mode {mode!r} is invalid "
                             f"(one of {', '.join(params.network_modes)} is expected)")
        if vlans and mode != params.network_mode_managed:
            raise ValueError(f"network '{name}': 'vlans' needs 'mode': '{params.network_mode_managed}'")
        self.name = name
        self.color = color
        self.shape = shape
        self.mode = mode
        self.allow_connection = allow_connection
        self.vlans = dict(vlans or {})
        self.net_adapters = {}

    def is_managed(self) -> bool:
        return self.mode == params.network_mode_managed

    def is_hub(self) -> bool:
        """Whether the machines share a hub (a plain one or a cable-hub): the engine is told
        nothing about such a network."""
        return self.mode in params.hub_network_modes

    def is_cable(self) -> bool:
        """Whether the students see the network as a cable: a cable or a cable-hub."""
        return self.mode in params.cable_network_modes

    def has_link_state(self) -> bool:
        """Whether the network is a real cable: the state of an interface is seen at the other end."""
        return self.mode == params.network_mode_cable

    def shown_mode(self, debug_project: bool) -> str:
        """The mode told of the network (info.json, a message of `sre connect`): a cable-hub is a
        cable to a student, its real mode only in a debug project."""
        if self.is_cable() and not debug_project:
            return params.network_mode_cable
        return self.mode

    def get_machines(self):
        for m in self.net_adapters.keys():
            yield m


# Kathara's rule for a device name (``Kathara.model.Machine.__init__``), checked by ``Machine()`` so that
# ``sre check`` refuses a bad name before any deployment: an uppercase letter, a dash or a dot would
# otherwise only fail in ``get_new_lab_from_scheme()``, at ``sre start``.
MACHINE_NAME_RE = _re.compile(r'[a-z0-9_]{1,30}')
MACHINE_NAME_RULE = "1 to 30 characters among a-z, 0-9 and _ (lowercase only)"


class Machine:
    """One container of the lab (built from ``NetScheme._machine_specs`` entries).

    The name must follow Kathara's device-name rule (``MACHINE_NAME_RULE``): ``ValueError`` otherwise.

    Networking options:

    * ``ipv6``: ``None`` (default) = the module-level ``ipv6`` lab option decides (and when that
      one is absent too, Kathara's own ``enable_ipv6`` setting, ``False`` by default);
      ``True``/``False`` = per-machine override.  With IPv6 enabled Kathara starts the container
      with ``net.ipv6.conf.all.disable_ipv6=0``, ``forwarding=1``, ``accept_ra=0``; otherwise
      IPv6 is disabled on every interface.
    * ``sysctls``: iterable of ``"net.<key>=<value>"`` strings (a dict is iterated over its
      keys, so ``{"net.ipv6.conf.all.accept_ra=2": True}`` works; a ``{name: value}`` dict is
      rejected by Kathara).  They are merged after Kathara's own defaults and win.

    Load:

    * ``weight``: what the machine weighs in the load of its project on a host, 1 being one
      plain idle container (``get_weight()``: ``None``, the default, takes the weight of the
      image in ``params.image_weights``, else ``params.default_machine_weight``).  A number, 0
      or more: ``ValueError`` otherwise.  It limits nothing (``mem`` and ``cpus`` are the
      limits Kathara knows); it only feeds the weight of the lab, ``NetScheme0.get_weight()``.
    """

    def __init__(self, name, image=params.default_docker_image, bridged=False, x11_host=False, mem="",
                 cpus=None, ipv6=None,
                 exec_commands=[],
                 sysctls={},
                 envs={},
                 ports=None, ulimits={}, volumes=[],
                 shell=None,
                 kathara_shell=None,
                 privileged=None, entrypoint=None, args=[],
                 hidden=False,
                 allow_connection=True,
                 color=None,
                 shape=None,
                 weight=None):
        if ports is None:
            ports = []
        if not isinstance(name, str) or not MACHINE_NAME_RE.fullmatch(name):
            raise ValueError(f"invalid machine name {name!r}: Kathara device names are {MACHINE_NAME_RULE}")
        if weight is not None and normalized_weight(weight) is None:
            raise ValueError(f"machine {name!r}: invalid weight {weight!r}: a number, 0 or more, is expected")
        self.weight = weight
        self.name = name
        self.image = image
        self.bridged = bridged
        self.x11_host = x11_host
        self.mem = mem
        self.cpus = cpus
        self.ipv6 = ipv6
        self.exec_commands = exec_commands
        self.sysctls = sysctls
        # Copy: the constructor's mutable default {} is shared across Machines;
        # post-construction mutations in get_new_lab_from_scheme (e.g. SRE_HOST_IP
        # for x11_host machines) must not leak into machines that didn't opt in.
        self.envs = dict(envs)
        self.ports = ports
        self.ulimits = ulimits
        self.volumes = volumes
        self.shell = shell
        self.kathara_shell = kathara_shell
        self.privileged = privileged
        self.entrypoint = entrypoint
        self.args = args
        self.hidden = hidden
        self.allow_connection = allow_connection
        self.shape = shape
        self.color = color

        self.net_adapters = {}

        if params.disable_volume_mount_on_root_partition:
            for v in self.volumes:
                v_host = v[0]
                if v_host.startswith('/'):
                    p = Path(v_host)
                    while not p.exists():
                        p = p.parent
                    if os.stat(p).st_dev == os.stat('/').st_dev:
                        error_quit(
                            f"Machine '{self.name}': volume host path '{v_host}' is on the root partition (disable_volume_mount_on_root_partition=True)")

        if self.privileged and not params.allow_privileged_machines:
            error_quit(
                f"Machine '{self.name}': privileged mode is disabled (allow_privileged_machines=False). Can't run in privileged mode")

        if not self.bridged and len(self.ports) > 0:
            error_quit("To add ports in a machine, you need to activate bridged mode")

    def get_weight(self):
        """The weight of the machine: the ``weight`` of its spec, else the weight of its image
        (``params.image_weights``, by short name), else ``params.default_machine_weight``."""
        if self.weight is not None:
            return self.weight
        return params.image_weights.get(params.docker_image_short_name(self.image),
                                        params.default_machine_weight)


def build_exetests_string(cmds) -> str:
    """Build the ``EXETESTS`` value for *cmds*, an iterable of ``(command, timeout)`` pairs."""
    return params.exetests_separator.join(f"{timeout}:{cmd}" for (cmd, timeout) in cmds)


def parse_exetests_output(output: bytes) -> list:
    """Parse the stdout of ``exetests.py`` into ``[(command, timeout, result, code), ...]``.

    *code* is the command's exit code, ``-1`` on timeout, ``-2`` when exetests printed
    something that is not an integer (an exception).  A truncated trailer stops the parse.
    """
    parsed = []
    output1 = output.decode("utf-8")
    separator, _, rest = output1.partition("\n")
    output2 = rest.split(f"\n{separator}\n")
    for i in range(0, len(output2) - 1, 2):
        ligne1 = ""
        try:
            ligne1, date1, result = output2[i].split("\n", 2)
        except ValueError:
            result = ""
        if not ligne1:
            continue
        timeout_s, cmd = ligne1.split(":", 1)
        timeout = int(timeout_s)
        date2, code_s = output2[i + 1].split("\n", 1)
        try:
            code = int(code_s.strip())
        except ValueError:
            code = -2
        parsed.append((cmd, timeout, result, code))
    return parsed


def run_host_command(command: str, timeout: int, cwd=None) -> tuple:
    """Run *command* on the host as the sre user and return ``(stdout, exit_code)``.

    Honours ``params.execute_commands_on_host`` (``"shell"`` or ``"split"``).  Returns
    ``-1`` as exit code on timeout (``timeout <= 0`` disables it) and ``-2`` on any other
    failure to run the command.
    """
    from .utils_privileges import preexec_drop_to_sre
    run_cmd = shlex.split(command) if params.execute_commands_on_host == "split" else command
    use_shell = params.execute_commands_on_host == "shell"
    try:
        proc = subprocess.run(
            run_cmd, shell=use_shell, capture_output=True, text=True,
            timeout=timeout if timeout > 0 else None,
            cwd=cwd,
            preexec_fn=preexec_drop_to_sre,
        )
        return proc.stdout, proc.returncode
    except subprocess.TimeoutExpired:
        return '', -1
    except Exception:
        return '', -2


class Grade0:
    """Base class for lab evaluation logic.

    Subclasses override :meth:`grade` to *register* tests and questions.  The
    actual execution happens later in :meth:`run_tests`, which drives a
    multi-step loop:

    1. Call :meth:`grade` to register commands (they return placeholder values).
    2. Execute all registered commands in containers (via :mod:`exetests`).
    3. Repeat for each additional step (``self.max_step``).
    4. Call :meth:`grade` a final time — commands now return real results.
    5. Save the archive.

    Key instance attributes available inside ``grade()``:

    * ``self.data`` — the ``Data0`` instance (via ``net_scheme``).
    * ``self.step`` — current step number (1-based).
    * ``self.max_step`` — highest step number registered so far.
    """

    def __init__(self, net_scheme):
        self.net_scheme = net_scheme
        self.archive_dirs = []
        self.files_to_save_in_archives = []
        self._tests = None
        self._allow_errors_in_tests = None
        self.step = 0
        self.max_step = 1
        self._questions = None
        self._questions_order = None
        self._questions_current_order = None
        self._cheat_answers = {}
        self._answers = {}
        self._grade_list = []
        self._grades = {}
        self._grade_parts: list[GradePart] = []
        self._errors = []
        self._total_grade_self_eval = 0
        self._total_max_self_eval = 0
        self._total_grade_exo_eval = 0
        self._total_max_exo_eval = 0
        self._bonus_in_self_eval = False  # a bonus element is in the scope: the mark is capped
        self._bonus_in_exo_eval = False
        # the total of the grades obtained, before the penalties of the hints: None for a scope in
        # which no grade element has a penalty rule (compute_total())
        self._total_grade_without_hints_self_eval = None
        self._total_grade_without_hints_exo_eval = None
        self._maximum_mark = params.default_maximum_mark
        self._use_numerical_marks = params.use_numerical_marks_by_default
        self._display_marks_in_auto_evaluations = params.display_marks_in_auto_evaluations_by_default
        self._mark_self_eval = None
        self._mark_exo_eval = None
        self._section_counter = []
        self.section_fmt = [('R', 1), ('N', 1), ('l', 2), ('N', 3)]
        self._eval_date = None
        self._re_eval_date = None
        # the container engine of the evaluated project, for the archive: set by an evaluation,
        # copied from the archive by a re-evaluation (None: an archive that did not record it)
        self._container_engine = None
        # the sre version of the evaluation, for the archive: set by an evaluation, copied from the
        # archive by a re-evaluation (None: an archive that did not record it)
        self._sre_version = None
        # the sre versions of the successive re-evaluations, oldest first (None in an evaluation)
        self._re_eval_sre_versions = None
        # the sources that graded (the lab file and the files of lib/ it uses, each named by the
        # id git gives its content: SRE/source_ids.py), for the archive: set by an evaluation,
        # copied from the archive by a re-evaluation (None: an archive that did not record
        # them, or sources that could not be told)
        self._sources = None
        # the sources of the successive re-evaluations, oldest first (None in an evaluation)
        self._re_eval_sources = None
        # the digest of the sources the project was started with (None: a project started
        # before they were recorded)
        self._start_sources = None
        # the files saved in the archive being graded again ({name: bytes}); None in an evaluation
        self._archived_files = None
        # the files the last grade() gave for the archive of this evaluation (save_in_archive())
        self._files_for_archive = {}
        self._default_language = 'en'
        self.auto_eval_count = 0
        self._exam_json = None
        # the hints the student took (entries of SRE.hints): read from the log of the project by an
        # evaluation, taken from the archive by a re-evaluation
        self._hints = []
        # the `hints` list of the archive being graded again, written back as it is; None in an
        # evaluation, and for an archive without the key
        self._archive_hints = None
        self._hints_text = None      # set_hints_text(): what the lab says of its hints
        # the lab ignores its hints (its attribute no_hints; set, like _default_language, by the
        # command that grades): no question has a level to take and no level taken counts
        self._no_hints = False
        # the highest level of the hints the lab offers and counts (its attribute max_hint_level,
        # set like _no_hints); None: every level
        self._max_hint_level = None
        # what the script of the lab adjusted when the project started (the record of its
        # .private/adjusted_parameters.json, read by run_tests(); set by re_eval.py from the
        # archive it grades again): written in the archive as it is; None: no key
        self._adjusted_parameters = None
        self._last_question = None   # the question registered last
        # what the hints cost on the grade elements (SRE.hint_penalties; both set, like _no_hints,
        # by the command that grades: utils.set_hint_settings()): the penalties of the lab as
        # parse() gives them (None: its hints are free), and whether a grade element that names
        # no question takes the questions registered just before it
        self._hint_penalties = None
        self._hint_penalties_by_order = False
        # the messages the lab wrote for the text beside the button of the hints
        # (SRE.hint_messages), as parse() gives them; None: sre writes it from the costs.  Set like
        # _hint_penalties
        self._hint_messages = None
        self.full_reset()

    def full_reset(self):
        """Reset all state including tests and answers (called from ``__init__``)."""
        self.step = 0
        self.max_step = 1
        self._tests = {}  # keys : (machine,step)->(cmd, timeout)->(result, code))
        self._allow_errors_in_tests = {}
        self._switch_tests = set()  # (network, step) keys of _tests registered by test_switch()
        self._host_tests = {}  # step -> {(command, timeout): (result, code)}
        self._allow_errors_in_host_tests = {}  # (step, command, timeout) -> True
        self._answers = {}  # hash -> answer
        self._hints = []
        self._eval_date = None
        self.reset_before_grade()

    def reset_before_grade(self):
        """Clear questions, grade list, and section counters before each call to :meth:`grade`."""
        # instructor() texts follow the mode of this project (`is True`: net_scheme may be a stand-in)
        set_instructor_context(getattr(self.net_scheme, 'instructor_texts', False) is True)
        self._questions = dict()  # hash->Question
        self._questions_order = dict()  # order -> [Question1, Question2, ...]
        self._questions_current_order = 100
        self._cheat_answers = {}  # state->(question_hash->answer)
        self._files_for_archive = {}  # file name -> bytes
        self._grade_list = []
        self._grades = dict()  # title -> GradeElement
        self._grade_parts = []
        self._section_counter = []
        self._hints_text = None
        self._last_question = None
        # per grade element (the key of _grades): the questions it names (None: it names none),
        # the questions registered just before it, and its own penalties (None: those of the lab)
        self._hint_links = {}
        # per question (its hash) that has messages of its own for the text beside the button of
        # its hints: those messages, parsed (an empty list: none, whatever the lab says)
        self._hint_messages_of = {}
        self._hint_messages_with_fragment = set()   # those written with an instructor() or hint() text
        self._questions_before_element = []    # the questions registered since the last element...
        self._questions_run_closed = False     # ...a run that the next question starts again
        self._hints_used_called = False        # the lab counts the hints itself (hints_used())

    def grade(self):
        """Override to register tests, questions, and grade elements.

        Called multiple times during :meth:`run_tests` — once per step plus a
        final time when all results are available.  Do **not** produce side-effects
        here; only call ``self.test()``, ``self.question_*()`` and
        ``self.add_grade_element()`` / ``self.set_grade()``.
        """
        self._grade_list = []
        self._grade_parts = []

    def _compute_mark(self, total_grade, total_max, cap=False):
        """Compute a mark from a ``(total_grade, total_max)`` pair.

        Returns ``None`` if ``total_max == 0``.
        Numerical mode (default): rounded to one decimal, scaled to ``_maximum_mark``.
        Letter mode: A+/A/B/C/D/F.
        With *cap* (bonus elements in the scope), *total_grade* is clamped to *total_max*:
        the mark never exceeds ``_maximum_mark``.
        """
        if total_max == 0:
            return None
        if cap:
            total_grade = min(total_grade, total_max)
        if self._use_numerical_marks:
            return math.ceil(10 * self._maximum_mark * total_grade / total_max) / 10
        else:
            ratio = total_grade / total_max
            if ratio >= 18 / 20:
                return "A+"
            elif ratio >= 16 / 20:
                return "A"
            elif ratio >= 14 / 20:
                return "B"
            elif ratio >= 12 / 20:
                return "C"
            elif ratio >= 10 / 20:
                return "D"
            else:
                return "F"

    def mark_self_eval(self):
        """Final mark over elements visible in self-eval (scope & SELF_EVAL_SCOPE)."""
        return self._compute_mark(self._total_grade_self_eval, self._total_max_self_eval,
                                  cap=self._bonus_in_self_eval)

    def mark_exo_eval(self):
        """Final mark over elements visible in non-auto eval / outline / sheet."""
        return self._compute_mark(self._total_grade_exo_eval, self._total_max_exo_eval,
                                  cap=self._bonus_in_exo_eval)

    def mark_without_hints_self_eval(self):
        """The mark of the self-evaluations had no hint been taken: computed like
        :meth:`mark_self_eval` from the total of the grades obtained; ``None`` when no grade
        element has a penalty rule in that scope (and when there is nothing to grade)."""
        if self._total_grade_without_hints_self_eval is None:
            return None
        return self._compute_mark(self._total_grade_without_hints_self_eval, self._total_max_self_eval,
                                  cap=self._bonus_in_self_eval)

    def mark_without_hints_exo_eval(self):
        """The same for the other evaluations (:meth:`mark_exo_eval`)."""
        if self._total_grade_without_hints_exo_eval is None:
            return None
        return self._compute_mark(self._total_grade_without_hints_exo_eval, self._total_max_exo_eval,
                                  cap=self._bonus_in_exo_eval)

    def _without_hints_for_archive(self) -> dict:
        """The keys of an archive that tell what the evaluation would have given without any
        hint: the total and the mark of each scope in which a grade element has a penalty rule
        (:meth:`compute_total`); nothing for a lab whose hints are free."""
        keys = {}
        if self._total_grade_without_hints_self_eval is not None:
            keys[params.archive_total_without_hints_self_keyword] = self._total_grade_without_hints_self_eval
            keys[params.archive_mark_without_hints_self_keyword] = self.mark_without_hints_self_eval()
        if self._total_grade_without_hints_exo_eval is not None:
            keys[params.archive_total_without_hints_exo_keyword] = self._total_grade_without_hints_exo_eval
            keys[params.archive_mark_without_hints_exo_keyword] = self.mark_without_hints_exo_eval()
        return keys

    def get_data(self):
        return self.net_scheme.get_data()

    def get_errors(self):
        return self._errors

    def get_grade_list(self):
        return self._grade_list

    def get_grade_parts(self):
        return self._grade_parts

    def get_answers(self):
        return self._answers

    def get_cheat_answers(self, state: str):
        return self._cheat_answers.get(state)

    def get_tests(self):
        return self._tests

    def get_exetests_strings(self, step: int):
        result = dict()
        for (machine, step1) in self._tests.keys():
            if step != step1:
                continue
            if (machine, step1) in self._switch_tests:
                continue  # console commands of a managed switch, not run through exetests
            result[machine] = build_exetests_string(self._tests[(machine, step)].keys())
        return result

    def get_running_lab_name(self):
        return self.net_scheme.running_lab_name

    def archived_file(self, filename):
        """The bytes of *filename* as saved in the archive being graded again (``sre re-eval``,
        ``sre check-eval``); ``None`` in an evaluation, or when the archive does not hold it.

        An archive names its files by their base name (``files_to_save_in_archives``), so only
        the last component of *filename* counts.
        """
        if self._archived_files is None:
            return None
        return self._archived_files.get(Path(filename).name)

    def save_in_archive(self, filename, content: bytes):
        """Save *content*, a file this evaluation is graded on, in its archive, under the base name
        of *filename*: :meth:`archived_file` gives it back when the archive is graded again.

        To be called in :meth:`grade` with the very bytes that are graded.  Nothing is saved when
        an archive is graded again: it keeps the files of the evaluation.  The files of an archive
        are bounded together (``params.archive_files_max_size``).
        """
        if self._archived_files is None:
            self._files_for_archive[Path(filename).name] = bytes(content)

    def _files_to_archive(self) -> dict:
        """``{name: bytes}``: the files of the archive of this evaluation, those of the project
        the lab names (``files_to_save_in_archives``) then those of :meth:`save_in_archive`, which
        win.  Over ``params.archive_files_max_size`` bytes together, the biggest are left out."""
        limit = params.archive_files_max_size
        files = {}
        if self.files_to_save_in_archives:
            fdir = Path(params.files_dir(self.get_running_lab_name()))
            if fdir.is_dir():
                for pattern in self.files_to_save_in_archives:
                    for fpath in fdir.iterdir():
                        if fpath.is_file() and fnmatch.fnmatch(fpath.name, pattern):
                            try:
                                with open(fpath, 'rb') as f:
                                    files[fpath.name] = f.read(limit + 1)
                            except Exception:
                                pass
        files.update(self._files_for_archive)
        kept, total = set(), 0
        for name in sorted(files, key=lambda n: (len(files[n]), n)):
            if total + len(files[name]) > limit:
                break
            kept.add(name)
            total += len(files[name])
        left_out = sorted(set(files) - kept)
        if left_out:
            message = (f"not saved in the archive, more than {limit >> 20} MiB of files: "
                       f"{', '.join(left_out)}")
            log_error(message)
            # in user mode the caller, a student, is told nothing: the host is
            log_to_host(f"{message} (evaluation of {self.get_running_lab_name()})")
        return {name: content for name, content in files.items() if name in kept}

    def increment_section_counter(self, level: int):
        if len(self._section_counter) < level + 1:
            self._section_counter += [0 for i in range(level + 1 - len(self._section_counter))]
        else:
            self._section_counter = self._section_counter[:(level + 1)]
        self._section_counter[level] += 1

    def set_section_counter(self, level: int, value: int):
        if len(self._section_counter) < level + 1:
            self._section_counter += [0 for i in range(level + 1 - len(self._section_counter))]
        else:
            self._section_counter = self._section_counter[:(level + 1)]
        self._section_counter[level] = value

    def section(self, level: int = 0, fmt=None, show: int = None, pad: str = None):
        self.increment_section_counter(level)
        return self.current_section(level, fmt, show, pad)

    def current_section(self, level: int = 0, fmt=None, show: int = None, pad: str = None):
        # fmt is a list of (type, depth[, prefix]) tuples, one per level.
        # type: R=ROMAN, r=roman, L=Letters, l=letters, N=number
        # depth: how many consecutive counters to display, ending at this level
        # prefix: optional string prepended to the result (default: '')
        # e.g. [('R',1),('N',2,' ')] → level 0: "I." / level 1: " I.1."
        if fmt is None:
            fmt = self.section_fmt

        def _to_roman(n: int) -> str:
            vals = [
                (1000, 'M'), (900, 'CM'), (500, 'D'), (400, 'CD'),
                (100, 'C'), (90, 'XC'), (50, 'L'), (40, 'XL'),
                (10, 'X'), (9, 'IX'), (5, 'V'), (4, 'IV'), (1, 'I'),
            ]
            result = ''
            for value, numeral in vals:
                while n >= value:
                    result += numeral
                    n -= value
            return result

        def _to_capital_letter(n: int) -> str:
            result = ''
            while n > 0:
                n, r = divmod(n - 1, 26)
                result = chr(ord('A') + r) + result
            return result

        def _to_lowercase_letter(n: int) -> str:
            result = ''
            while n > 0:
                n, r = divmod(n - 1, 26)
                result = chr(ord('a') + r) + result
            return result

        def _convert(n: int, fmt_type: str) -> str:
            match fmt_type:
                case 'R':
                    return _to_roman(n)
                case 'r':
                    return _to_roman(n).lower()
                case 'L':
                    return _to_capital_letter(n)
                case 'l':
                    return _to_lowercase_letter(n)
                case _:
                    return str(n)

        entry = fmt[level] if level < len(fmt) else ('N', level + 1)
        _, depth = entry[:2]
        prefix = pad if pad is not None else (entry[2] if len(entry) > 2 else '')
        if show is not None:
            depth = show
        start = max(0, level - depth + 1)
        parts = [_convert(self._section_counter[j] if j < len(self._section_counter) else 0,
                          fmt[j][0] if j < len(fmt) else 'N')
                 for j in range(start, level + 1)]
        return prefix + ".".join(parts) + ". "

    def load_answers(self):
        """Load student answers from ``answers.json`` into ``self._answers``."""
        self._answers = {}
        try:
            fd = os.open(params.answers_filename(running_lab_name=self.get_running_lab_name()),
                         os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd) as f:
                self._answers = json.load(f)
        except (OSError, json.JSONDecodeError):
            self._answers = {}

    def load_hints(self):
        """Load the hints the student took in the project (its ``.private/hints.log``, written by
        ``sre hint``) for :meth:`hints_used`."""
        self._hints = hints_log.read_log(params.hints_log_filename(self.get_running_lab_name()))

    def load_adjusted_parameters(self):
        """Load what the script of the lab adjusted when the project started (its
        ``.private/adjusted_parameters.json``), for the archive of the evaluation.  The command
        already set these attributes on the lab module, and refused a file it could not use."""
        try:
            self._adjusted_parameters = adjust_parameters.read(
                params.adjusted_parameters_filename(self.get_running_lab_name()))
        except adjust_parameters.AdjustError:
            self._adjusted_parameters = None

    def load_sources(self):
        """The sources that grade this evaluation (the file the lab module was imported from
        and the files of ``lib/`` it uses, each named by the id git gives its content:
        ``utils.sources_of_lab``) and the digest of those the project was started with (its
        ``.private/sources.json``), for the archive.  Neither stops an evaluation: what cannot
        be told is ``None`` and its key is left out."""
        self._sources = sources_of_lab(_lab_module())
        started_with = source_ids.read(params.sources_filename(self.get_running_lab_name()))
        self._start_sources = None if started_with is None else started_with[params.sources_digest_keyword]

    def _hints_counted(self) -> list:
        """The entries of the hints taken that count: all of them, but the levels above the
        highest one the lab offers (``max_hint_level``)."""
        if self._max_hint_level is None:
            return self._hints
        return [e for e in self._hints if e[hints_log.LEVEL] <= self._max_hint_level]

    @property
    def hints(self) -> list:
        """The hints the student took, oldest first: one dict per level taken, with the hash of
        its question (``"question"``), the level (``"level"``) and the local time
        (``"at"``, ISO 8601).  Empty in a lab that ignores its hints (``no_hints = True``); in
        a lab that caps their level (``max_hint_level``), without the levels above it."""
        return [] if self._no_hints else [dict(e) for e in self._hints_counted()]

    @property
    def last_question_hash(self) -> str | None:
        """The hash of the question registered last (``None`` before the first one): what
        :meth:`hints_used` takes for a question registered without ``hash=``."""
        return self._last_question.question_hash if self._last_question is not None else None

    def hints_used(self, hash=None) -> int:
        """How many levels of hints (``hint()`` texts of the descriptions) the student took: for
        the question registered with ``hash=``*hash*, or in the whole lab without argument.

        The number is the one of the start of the evaluation, the same at every pass of
        :meth:`grade`; an evaluation graded again (``sre re-eval``) gets the one of its archive.
        For one question it never exceeds the levels its description has now.  In a lab that
        ignores its hints (``no_hints = True``) it is 0, whatever was taken before; in a lab
        that caps their level (``max_hint_level``), a level above the cap counts for nothing."""
        self._hints_used_called = True
        if self._no_hints:
            return 0
        if hash is None:
            return sum(hints_log.used_levels(self._hints_counted()).values())
        q = self._questions.get(hash)
        if q is None:
            return hints_log.used(self._hints_counted(), hash)
        return self._hints_used_of(q)

    def _hint_levels_of(self, q) -> int:
        """How many levels of hints the question *q* has for its student: the highest level of
        the ``hint()`` texts of its description, at most the highest level the lab offers
        (``max_hint_level``), and none in a lab that ignores its hints."""
        if self._no_hints:
            return 0
        levels = max(hint_levels(q.description), default=0)
        return levels if self._max_hint_level is None else min(levels, self._max_hint_level)

    def _hints_used_of(self, q) -> int:
        """The levels taken of the question *q*: at most the levels of its description."""
        return min(hints_log.used(self._hints, q.question_hash), self._hint_levels_of(q))

    def set_hints_text(self, text):
        """Say what taking hints does to the grading: *text* (a ``str`` or a ``tr()`` text,
        markdown) is shown with the evaluations, and before the student confirms each hint.
        Call it from :meth:`grade`; it may tell the number taken (:meth:`hints_used`).  Without
        it a hint is shown as soon as it is asked for, and only the count is displayed."""
        self._hints_text = text

    #
    # What the hints cost on the grade elements (SRE.hint_penalties)
    #

    def _registered(self, q, own_messages=None, written=None):
        """The question *q* was just registered: with the questions registered since the last
        grade element, it is what the next elements take when the lab links them by order.
        *own_messages*: its own messages for the text beside the button of its hints, parsed
        (``None``: those of the lab), and *written*: as the lab wrote them."""
        self._last_question = q
        if own_messages is not None:
            self._hint_messages_of[q.question_hash] = own_messages
            if hint_messages_module.has_fragment(written):
                self._hint_messages_with_fragment.add(q.question_hash)
        if self._questions_run_closed:
            self._questions_before_element = []
            self._questions_run_closed = False
        self._questions_before_element.append(q.question_hash)

    def _hint_questions_of(self, g) -> tuple:
        """The hashes of the questions whose hints count on the grade element *g*: those it
        names (``add_grade_element(hints=)``), else, in a lab that links by order
        (``hint_penalties_by_order``), the questions registered just before it."""
        link = self._hint_links.get(_tt_hash_str(g.title))
        if link is None:
            return ()
        named, before, _ = link
        if named is not None:
            return named
        return before if self._hint_penalties_by_order else ()

    def _hint_rule_of(self, g):
        """The rule of the grade element *g*: ``(its questions that have hints, its parsed
        penalties)``; ``None`` when the hints cost nothing on it (no penalties, no question
        with hints, a lab that ignores its hints, an element that gives no points: the elements
        that only take points off, ``max_grade`` 0, are left alone)."""
        if self._no_hints or not hint_penalties.gives_points(g.max_grade):
            return None
        link = self._hint_links.get(_tt_hash_str(g.title))
        if link is None:
            return None
        scales = link[2] if link[2] is not None else self._hint_penalties
        if hint_penalties.is_free(scales):
            return None
        questions = [self._questions[h] for h in self._hint_questions_of(g) if h in self._questions]
        questions = [q for q in questions if self._hint_levels_of(q) > 0]
        if not questions:
            return None
        return questions, scales

    def _hint_penalty_of(self, g) -> dict | None:
        """What the hints taken cost on the grade element *g*, per scope it is graded in and has
        penalties for (``GradeElement.hint_penalty``); ``None`` without a rule."""
        rule = self._hint_rule_of(g)
        if rule is None:
            return None
        questions, scales = rule
        levels = [self._hints_used_of(q) for q in questions]
        penalty = {name: hint_penalties.entry(scales[name], levels, g.grade)
                   for name, bit in hint_penalties.SCOPES
                   if g.scope & bit and scales.get(name) is not None}
        return penalty or None

    def _hint_costs(self) -> dict:
        """Per question whose hints cost something (its hash): what each of its levels costs,
        per scope, as ``info.json`` tells it (``hint_penalties.costs()``)."""
        rules = {}
        for g in self._grade_list:
            rule = self._hint_rule_of(g)
            if rule is not None:
                for q in rule[0]:
                    rules.setdefault(q.question_hash, []).append((g.scope, rule[1]))
        costs = {}
        for question_hash, of_question in rules.items():
            found = hint_penalties.costs(of_question, self._hint_levels_of(self._questions[question_hash]))
            if found:
                costs[question_hash] = found
        return costs

    def _hint_messages_for(self, q, costs) -> list | None:
        """The messages of the question *q* for the text beside the button of its hints, one
        entry per level as ``info.json`` holds them (``hint_messages.of_question()``): its own,
        else those of the lab at the levels that cost something (*costs*: its ``hint_costs``).
        ``None`` when ``sre`` writes the text at every level, and in a lab that ignores its
        hints."""
        return hint_messages_module.of_question(self._hint_messages_of.get(q.question_hash),
                                                self._hint_messages, costs, self._hint_levels_of(q))

    def _hints_have_a_cost(self) -> bool:
        """Whether a hint costs something in this project, as :meth:`grade` just registered it:
        a level of the hints of a question takes points off a grade element, in a
        self-evaluation or in the other evaluations (:meth:`_hint_costs`), or the lab counts
        the hints itself (:meth:`hints_used`).  Where they cost nothing, a project takes no
        hint from the other projects of the lab of its student (``sre transfer-hints``):
        there is no penalty to escape, and it starts like a new one."""
        return self._hints_used_called or bool(self._hint_costs())

    def hint_penalty_links(self) -> list:
        """What links the grade elements to the hints of the questions, as registered (for
        ``sre check``, which says what is wrong with it): one dict per grade element, with its
        ``title``, ``scope`` and ``max_grade``, the hashes of the ``questions`` whose hints count
        on it, ``named`` (it names them itself with ``hints=``) and ``own``, its own penalties
        as ``hint_penalties.parse()`` gives them (``None``: those of the lab)."""
        result = []
        for g in self._grade_list:
            link = self._hint_links.get(_tt_hash_str(g.title))
            if link is None:
                continue
            result.append({'title': g.title, 'scope': g.scope, 'max_grade': g.max_grade,
                           'questions': self._hint_questions_of(g), 'named': link[0] is not None,
                           'own': link[2]})
        return result

    def _hints_for_archive(self) -> list | None:
        """The ``hints`` list of the archive: the hints taken, each with the title of its question
        and the number of levels that question has when it is one of the lab.  ``None`` (no key)
        for a lab without hints in which none was taken, and for a lab that ignores its hints
        (``no_hints = True``).  Graded again: the list of the archive, as it was, also by a lab
        that ignores its hints now (what the student took then is no choice of the lab)."""
        if self._archive_hints is not None:
            return [dict(e) for e in self._archive_hints]
        if self._no_hints:
            return None
        known = {}
        has_hints = False
        for q in self._questions.values():
            levels = self._hint_levels_of(q)
            has_hints = has_hints or levels > 0
            known[q.question_hash] = (q, levels)
        if not has_hints and not self._hints:
            return None
        entries = []
        for e in self._hints_counted():     # (without the levels above the cap of the lab)
            e = dict(e)
            if e[hints_log.QUESTION] in known:
                q, levels = known[e[hints_log.QUESTION]]
                title = strip_instructor(q.title)
                e[hints_log.TITLE] = dict(title) if isinstance(title, dict) else str(title)
                e[hints_log.LEVELS] = levels
            entries.append(e)
        return entries

    def get_questions_ordered(self):
        q = []
        for _, v in sorted(self._questions_order.items()):
            q += v
        return q

    def export_questions(self):
        pass

    def test_host(self, command, step=1, timeout: int = params.default_timeout, default_value='',
                  default_code: int = 0, allow_error: bool = False):
        """Register and retrieve the result of a host-side test command.

        On the first call (registration pass) returns *default_value* / *default_code*.
        On subsequent calls (result pass) returns the actual ``(stdout, exit_code)``.
        Set *allow_error* to suppress error recording on non-zero exit.
        """
        if params.execute_commands_on_host is False:
            sys.exit("test_host() is disabled by params.execute_commands_on_host")
        if self.max_step < step:
            self.max_step = step
        if step not in self._host_tests:
            self._host_tests[step] = {}
        if allow_error and (step, command, timeout) not in self._allow_errors_in_host_tests:
            self._allow_errors_in_host_tests[(step, command, timeout)] = True
        if (command, timeout) not in self._host_tests[step]:
            self._host_tests[step][(command, timeout)] = (default_value, default_code)
            return default_value, default_code
        return self._host_tests[step][(command, timeout)]

    def _ops_log(self) -> OperationsLog:
        """The project's :class:`OperationsLog` for an evaluation: a disabled one when ``net_scheme``
        is a stand-in without it, or when the log keeps the states only (instructor mode)."""
        ops_log = getattr(self.net_scheme, 'ops_log', None)
        if not ops_log or getattr(ops_log, 'log_evaluations', True) is False:
            return OperationsLog.disabled()
        return ops_log

    def _log_grade_results(self, ops_log) -> None:
        """Append the grade elements of the last :meth:`grade` pass, then the totals and marks of
        both scopes, to the operations log (debug projects only; nothing without grade element)."""
        if not ops_log.enabled or not self._grade_list:
            return

        def text(value):
            return TranslatedText.from_value(value, self._default_language).resolve(self._default_language)

        scope_labels = {params.SELF_EVAL_SCOPE: "self-eval only", params.EXO_EVAL_SCOPE: "exo-eval only"}
        lines = [format_grade(text(g.title), g.grade, g.max_grade,
                              part=text(g.grade_part) if g.grade_part else None,
                              scope=scope_labels.get(g.scope), bonus=g.bonus,
                              hints=hint_penalties_module.log_note(g.hint_penalty))
                 for g in self._grade_list]
        maximum = self._maximum_mark if self._use_numerical_marks else None
        lines.append(format_total("self-eval", self._total_grade_self_eval, self._total_max_self_eval,
                                  self._mark_self_eval, maximum))
        if self._total_grade_without_hints_self_eval is not None:
            lines.append(format_total("self-eval without hints", self._total_grade_without_hints_self_eval,
                                      self._total_max_self_eval, self.mark_without_hints_self_eval(), maximum))
        lines.append(format_total("exo-eval", self._total_grade_exo_eval, self._total_max_exo_eval,
                                  self._mark_exo_eval, maximum))
        if self._total_grade_without_hints_exo_eval is not None:
            lines.append(format_total("exo-eval without hints", self._total_grade_without_hints_exo_eval,
                                      self._total_max_exo_eval, self.mark_without_hints_exo_eval(), maximum))
        ops_log.lines(lines)

    def test(self, machine_name, command, step=1, timeout: int = params.default_timeout, default_value='',
             default_code: int = 0, allow_error: bool = False):
        """Register and retrieve the result of a command executed inside *machine_name*.

        On the first call (registration pass) returns *default_value* / *default_code*.
        On subsequent calls (result pass) returns the actual ``(stdout, exit_code)``.
        *timeout* is in seconds.  Set *allow_error* to suppress error recording.
        """
        if self.max_step < step:
            self.max_step = step
        if (machine_name, step) not in self._tests:
            self._tests[(machine_name, step)] = {}
        if allow_error and (machine_name, step, command, timeout) not in self._allow_errors_in_tests:
            self._allow_errors_in_tests[(machine_name, step, command, timeout)] = True
        if (command, timeout) not in self._tests[(machine_name, step)]:
            self._tests[(machine_name, step)][(command, timeout)] = (default_value, default_code)
            return default_value, default_code
        return self._tests[(machine_name, step)][(command, timeout)]

    def test_switch(self, network_name, command, step=1, default_value='', default_code: int = 0,
                    allow_error: bool = False):
        """Register and retrieve the result of a console command of the managed switch *network_name*.

        *network_name* is a network declared with ``'mode': 'managed'``; *command* is one line of
        its management console, e.g. ``vlan/print``.  A word ``@machine`` stands for the number of
        the port *machine* is plugged into (``port/print @pc1``).

        Same contract as :meth:`test`: *default_value* / *default_code* on the registration pass,
        the actual ``(output, code)`` afterwards.  *code* is ``0``, the error number given by the
        switch, or ``-2`` when the command could not be run.  The result is stored with the tests
        of the machines (under the name of the network), so archives keep it.
        """
        get_network = getattr(self.net_scheme, 'get_network', None)
        if get_network is not None:
            net = get_network(network_name)
            if net is None or not net.is_managed():
                raise ValueError(f"test_switch(): '{network_name}' is not a managed switch of this lab")
        self._switch_tests.add((network_name, step))
        return self.test(network_name, command, step=step, timeout=_SWITCH_TEST_TIMEOUT,
                         default_value=default_value, default_code=default_code, allow_error=allow_error)

    @staticmethod
    def _apply_section(section: str, title) -> TranslatedText:
        """Prepend *section* to every language value in *title*."""
        tt = TranslatedText.from_value(title)
        if not section:
            return tt
        return TranslatedText({lang: section + text for lang, text in tt.items()})

    def _own_hint_messages(self, title, hint_messages):
        """The argument ``hint_messages`` of the question *title*, parsed; a ``ValueError`` that
        names the question for a value that gives no messages."""
        try:
            return hint_messages_module.parse(hint_messages, self._default_language)
        except hint_messages_module.MessageError as e:
            raise ValueError(f"hint_messages of the question {title!r}: {e}") from None

    def question_text(self, title, section='', description='', hash=None, order=None, default_answer='',
                      cheat_answers=None, hint_messages=None):
        """Register a free-text question and return the student's current answer string.

        Returns *default_answer* if the student has not answered yet.
        *cheat_answers* maps state names to answer strings used in automated testing.

        *hint_messages*: the text shown beside the button of the hints of this question, in
        place of the one of the lab (its attribute ``hint_messages``) and of the sentence
        ``sre`` writes from the costs: one text for every level, or a list with one text per
        level (the message read before that level is taken; an empty text: the sentence of
        ``sre`` at that level, ``[]``: at every level).  The placeholders ``{penalty}``,
        ``{penalty_now}``, ``{cost}``, ``{now}``, ``{level}`` and ``{levels}`` are filled from
        what the hints of the question cost (``SRE.hint_messages``).
        """
        own_messages = None if hint_messages is None else self._own_hint_messages(title, hint_messages)
        title = self._apply_section(section, title)
        if order is None:
            order1 = self._questions_current_order
            self._questions_current_order = ((self._questions_current_order // 100) + 1) * 100
        else:
            order1 = order

        q = QuestionText(title, description, hash, order1, default_language=self._default_language)
        if order1 not in self._questions_order:
            self._questions_order[order1] = []
        self._questions_order[order1].append(q)

        if q.question_hash in self._questions:
            write_error(f"Duplicate question hash {q.question_hash}")
        self._questions[q.question_hash] = q
        self._registered(q, own_messages, hint_messages)

        if cheat_answers is not None:
            for state, answer in cheat_answers.items():
                if state not in self._cheat_answers:
                    self._cheat_answers[state] = {}
                self._cheat_answers[state][q.question_hash] = answer

        answer = self._stored_answer(q)
        return default_answer if answer is None else answer

    def _stored_answer(self, q):
        """The stored answer of the question *q*, ``None`` without one: the entry of the answers
        under its hash, else under its ``legacy_hash`` (the hash it had when every language of
        its texts counted: the answers files and the archives written at that time)."""
        for question_hash in (q.question_hash, q.legacy_hash):
            if question_hash is not None and question_hash in self._answers:
                return self._answers[question_hash]
        return None

    _FORM_FIELD_RE = _FORM_SPEC_FIELD_RE  # the one regex of the grammar (SRE.form_spec.FIELD_RE)

    def question_form(self, title, section='', description='', hash=None, order=None, cheat_answers=None,
                      hint_messages=None):
        """Register a form question with inline @@{field_name:spec}@@ fields.

        spec: a regex (single-line text input), '>a|b' or 'Label>>>value|...' (dropdown),
        '?' / '?true' (checkbox), '+' / '+N' (multi-line free text of N visible lines,
        params.default_form_field_lines by default); the grammar is that of SRE.form_spec.
        A text input or a dropdown named @@{field_name~N:spec}@@ is drawn inline, N characters
        wide, on the row of its label and of the other inline fields of its source line
        (the field is still field_name).
        Returns the student's answers as a dict {field_name: value}, or {} if none yet.
        cheat_answers format: {state_name: {field_name: value, ...}}
        hint_messages: the text beside the button of the hints of this question, as for
        :meth:`question_text`.
        """
        own_messages = None if hint_messages is None else self._own_hint_messages(title, hint_messages)
        title = self._apply_section(section, title)
        from .common import QuestionForm

        # The @@{field:spec}@@ markers are language-independent, so when the description is a
        # TranslatedText (wrapped in tr()) the fields come from one of its values.  The full
        # TranslatedText is still stored on the question for per-language rendering.
        fields = _form_fields(description)

        if order is None:
            order1 = self._questions_current_order
            self._questions_current_order = ((self._questions_current_order // 100) + 1) * 100
        else:
            order1 = order

        q = QuestionForm(title, description, hash, order1, fields, default_language=self._default_language)
        if order1 not in self._questions_order:
            self._questions_order[order1] = []
        self._questions_order[order1].append(q)

        if q.question_hash in self._questions:
            write_error(f"Duplicate question hash {q.question_hash}")
        self._questions[q.question_hash] = q
        self._registered(q, own_messages, hint_messages)

        if cheat_answers is not None:
            for state, field_answers in cheat_answers.items():
                if state not in self._cheat_answers:
                    self._cheat_answers[state] = {}
                self._cheat_answers[state][q.question_hash] = json.dumps(
                    field_answers, ensure_ascii=False
                )

        answer = self._stored_answer(q)
        if answer is not None:
            try:
                return json.loads(answer)
            except (json.JSONDecodeError, TypeError):
                return {}
        return {}

    def question_dummy(self, title, section='', description='', hash=None, order=None, hint_messages=None):
        """Register a display-only block (no answer widget shown to the student).
        *hint_messages*: the text beside the button of its hints, as for :meth:`question_text`."""
        own_messages = None if hint_messages is None else self._own_hint_messages(title, hint_messages)
        title = self._apply_section(section, title)
        if order is None:
            order1 = self._questions_current_order
            self._questions_current_order = ((self._questions_current_order // 100) + 1) * 100
        else:
            order1 = order

        q = QuestionDummy(title, description, hash, order1, default_language=self._default_language)
        if order1 not in self._questions_order:
            self._questions_order[order1] = []
        self._questions_order[order1].append(q)

        if q.question_hash in self._questions:
            write_error(f"Duplicate question hash {q.question_hash}")
        self._questions[q.question_hash] = q
        self._registered(q, own_messages, hint_messages)

    def add_grade_part(self, title, description=''):
        """Register a new :class:`GradePart` group and return it.

        Pass the returned object to ``add_grade_element(..., grade_part=...)``
        to associate elements with this part.  Parts are displayed in
        registration order (with a subtotal row per part) in the GUI
        evaluation view and in ``sre outline`` PDFs.
        """
        if description:
            description = TranslatedText.from_value(description, self._default_language)
        gp = GradePart(title=title, description=description)
        if any(p.title == title for p in self._grade_parts):
            write_error(f"Duplicate grade part title = {title}")
        self._grade_parts.append(gp)
        return gp

    def add_grade_element(self, title, max_grade, description='', grade=0, scope=params.BOTH_EVAL_SCOPE,
                          grade_part=None, bonus=False, hints=None, hint_penalties=None):
        """Add a graded rubric item.  Initial *grade* defaults to 0; use :meth:`set_grade` to update it.

        ``scope`` is a bitmask: ``SELF_EVAL_SCOPE`` (1) for self-eval only,
        ``EXO_EVAL_SCOPE`` (2) for non-auto eval / outline / sheet only,
        ``BOTH_EVAL_SCOPE`` (3, default) for both audiences.

        ``grade_part`` optionally associates this element with a
        :class:`GradePart` previously returned by :meth:`add_grade_part`.

        ``bonus`` makes a bonus element: its grade counts in the totals but its
        *max_grade* does not (neither in the total nor in the subtotal of its part),
        and the mark is capped at the maximum mark.  The reports still show its
        *max_grade*, with the word "Bonus".

        ``hints`` names the questions whose hints cost points on this element: the ``hash=`` of
        a question, or a list of them (:attr:`last_question_hash` for the question registered
        last).  The cost is the one of the lab attribute ``hint_penalties``, or the one given
        here as ``hint_penalties`` (the same forms: a list with one value per level,
        ``["20%", "35%", "50%"]`` or ``[0.5, 1]``, or a table of lists per scope; ``[]``: the
        hints cost nothing on this element).  Without ``hints`` the element names no question,
        unless the lab sets ``hint_penalties_by_order = True``: it then takes the questions
        registered just before it (``hints=()``: none all the same).  The grade given to the
        element stays the grade obtained: the penalty is removed in the totals and shown beside
        it in the reports.
        """
        if scope not in params.grade_scopes:
            raise ValueError(f"Invalid scope {scope!r}; expected one of {params.grade_scopes}")
        if hints is not None:
            named = (hints,) if isinstance(hints, str) else hints
            if not isinstance(named, (list, tuple)) or not all(isinstance(h, str) and h for h in named):
                raise TypeError(f"hints of the grade element {title!r}: the hash of a question, or a list of "
                                f"hashes, is expected, got {hints!r}")
            hints = tuple(dict.fromkeys(named))
        own_penalties = None
        if hint_penalties is not None:
            try:
                own_penalties = hint_penalties_module.parse(hint_penalties)
            except hint_penalties_module.PenaltyError as e:
                raise ValueError(f"hint_penalties of the grade element {title!r}: {e}") from None
        if description:
            description = TranslatedText.from_value(description, self._default_language)
        grade_part_title = None
        if grade_part is not None:
            if not isinstance(grade_part, GradePart):
                raise TypeError(f"grade_part must be a GradePart, got {type(grade_part).__name__}")
            if grade_part not in self._grade_parts:
                write_error(f"Unregistered grade part {grade_part.title!r} passed to add_grade_element")
            grade_part_title = grade_part.title
        g = GradeElement(title=title, max_grade=max_grade, description=description, grade=grade, scope=scope,
                         grade_part=grade_part_title, bonus=bool(bonus))
        self._grade_list.append(g)
        key = _tt_hash_str(title)
        if key in self._grades:
            write_error(f"Duplicate grade title = {title}")
        self._grades[key] = g
        self._hint_links[key] = (hints, tuple(self._questions_before_element), own_penalties)
        self._questions_run_closed = True

    def set_grade(self, title, grade):
        """Set the numeric *grade* for the element previously registered under *title*."""
        self._grades[_tt_hash_str(title)].grade = grade

    def save_lab_info(self):
        """Write ``info.json`` of the project, what its student reads: the lab, its machines,
        its questions.  Of the hints of a question (``hint()``) it holds the levels the student
        took and no other, so the log of the hints is read here, under its lock until the file
        is written: a hint taken meanwhile is in the file, or in the one written next.

        Each call puts a new file in place, with the same text or not.  Who follows the file
        counts on it: the Qt GUI and the web agent load it again when it is another file, and
        `sre eval`, which writes it again for a lab file newer than it, finds it newer next time
        (a lab file edited without effect would else be looked at by every later evaluation)."""
        with hints_log.locked(params.hints_lock_filename(self.net_scheme.running_lab_name)):
            self.load_hints()
            self._save_lab_info()

    def _save_lab_info(self):
        debug_project = os.path.exists(
            params.debug_project_marker_filename(self.net_scheme.running_lab_name)
        )
        instructor_mode = os.path.exists(
            params.instructor_mode_marker_filename(self.net_scheme.running_lab_name)
        )
        if debug_project:
            visible_machines = list(self.net_scheme.get_machines())
        else:
            visible_machines = [m for m in self.net_scheme.get_machines() if not m.hidden]
        lab_hash = self.net_scheme.get_lab_hash()

        engine = self.net_scheme.engine

        def _get_status(m):
            return m, engine.machine_status(lab_hash, m.name)

        status_map = {}
        with ThreadPoolExecutor(max_workers=min(params.max_docker_concurrency, len(visible_machines))) as executor:
            for m, status in executor.map(_get_status, visible_machines):
                status_map[m.name] = (m, status)

        info_machines = []
        for m in visible_machines:
            m, status = status_map[m.name]
            interfaces = []
            for net, netAdapter in m.net_adapters.items():
                interfaces.append(InfoInterface(network=net.name, interface_name=f"eth{netAdapter.interface}"))
            info_machines.append(
                InfoMachine(name=m.name, status=status if status is not None else "", hidden=m.hidden,
                            bridged=m.bridged,
                            x11_host=m.x11_host,
                            ports=m.ports,
                            allow_connection=m.allow_connection,
                            color=m.color or "",
                            shape=m.shape or "",
                            interfaces=interfaces))

        network_colors = {
            net.name: net.color
            for m in visible_machines
            for net in m.net_adapters
            if net.color
        }
        network_shapes = {
            net.name: net.shape
            for m in visible_machines
            for net in m.net_adapters
            if net.shape
        }
        # the networks a student sees (every network of a debug project), as switches; a cable or
        # a cable-hub is a cable to a student (a line of the schema, named in cable_networks), its
        # real mode in a debug project only
        visible_networks = (self.net_scheme.get_networks() if debug_project
                            else self.net_scheme.get_visible_networks())
        info_switches = [InfoSwitch(name=net.name, mode=net.shown_mode(debug_project),
                                    allow_connection=bool(net.allow_connection))
                         for net in visible_networks if net.net_adapters]
        cable_networks = sorted({net.name for m in visible_machines for net in m.net_adapters if net.is_cable()})

        # the lab of this project: when several are evaluated at once, the module this thread
        # imported, with what the script of the lab adjusted for this very project
        module_rvlab = _lab_module()
        if module_rvlab is None:
            raise KeyError(params.srelab_py_name.removesuffix(".py"))
        default_language = getattr(module_rvlab, 'default_language', 'en')
        self._default_language = default_language
        # before grade(): a lab that ignores its hints counts none in the texts it builds there
        set_hint_settings(self, module_rvlab)
        show_nat_network = getattr(module_rvlab, 'show_nat_network', params.default_show_nat_network)
        nat_network_name = getattr(module_rvlab, 'host_network_name', params.default_host_network_name)
        nat_network_color = getattr(module_rvlab, 'host_network_color', params.default_host_network_color)
        host_network_exploded = getattr(module_rvlab, 'host_network_exploded',
                                        params.default_host_network_exploded)
        host_network_edge_relative_length = float(getattr(
            module_rvlab, 'host_network_edge_relative_length',
            params.default_host_network_edge_relative_length))
        schema_splines = getattr(module_rvlab, 'schema_splines', params.graphviz_default_splines)
        schema_overlap = getattr(module_rvlab, 'schema_overlap', params.graphviz_default_overlap)

        if self.step == 0:
            self.grade()
            self.step += 1

        questions = self.get_questions_ordered()

        if hasattr(module_rvlab, 'title'):
            title = module_rvlab.title
        else:
            lab_name = params.get_lab_name_from_running_lab_name(self.get_running_lab_name())
            title = lab_name.removesuffix('.py')
        title = TranslatedText.from_value(title, default_language)

        if hasattr(module_rvlab, 'delay_between_self_grade'):
            delay_between_self_grade = module_rvlab.delay_between_self_grade
        else:
            delay_between_self_grade = 0

        if hasattr(module_rvlab, 'allow_self_grade'):
            allow_self_grade = module_rvlab.allow_self_grade
        else:
            allow_self_grade = False

        if debug_project:
            delay_between_self_grade = 0
            allow_self_grade = True
        if hasattr(module_rvlab, 'export_kathara_project'):
            export_kathara_project = module_rvlab.export_kathara_project
        else:
            export_kathara_project = False

        eval_interval_without_exam_mode = getattr(module_rvlab, 'eval_interval_without_exam_mode', params.default_eval_interval_without_exam_mode)
        eval_before_exit = getattr(module_rvlab, 'eval_before_exit', False)
        allow_save_restore = getattr(module_rvlab, 'allow_save_restore', False)
        allow_local_save_restore = local_save_restore_allowed(module_rvlab)
        export_schema_pdf = bool(getattr(module_rvlab, 'export_schema_pdf', True))

        informations = TranslatedText.from_value(self.net_scheme.informations, default_language)
        for q in questions:
            q.title = TranslatedText.from_value(q.title, default_language)
            q.description = TranslatedText.from_value(q.description, default_language)
        # numbered sections, references and table of contents (markers of SRE.informations):
        # the numbers come from the course, the questions refer to them (bare numbers, no link)
        informations, numbering = resolve_informations(informations)
        for q in questions:
            q.title = resolve_text(q.title, numbering)
            q.description = resolve_text(q.description, numbering)

        net_scheme_cls = type(self.net_scheme)
        # debug and instructor-mode projects: every state can be applied; the ones a student
        # could not apply are listed in admin_only_states
        all_states_allowed = debug_project or instructor_mode
        if all_states_allowed:
            user_allowed_states_raw = {}
            for state in net_scheme_cls.get_state_methods():
                if state in params.lifecycle_state_names:
                    continue
                desc = ''
                for klass in net_scheme_cls.__mro__:
                    fn = klass.__dict__.get(state)
                    if fn is not None and getattr(fn, '_is_sre_state', False):
                        desc = getattr(fn, '_sre_state_description', '')
                        break
                user_allowed_states_raw[state] = desc
        else:
            user_allowed_states_raw = (
                net_scheme_cls.get_user_allowed_states()
                if getattr(module_rvlab, 'allow_user_states', False) else {}
            )
        user_allowed_states = {
            state: resolve_text(TranslatedText.from_value(desc, default_language), numbering) if desc else desc
            for state, desc in user_allowed_states_raw.items()
        }

        # the hints: how many levels each question has, and how many its student took (none and
        # none in a lab that ignores its hints: no key about them is written, and below no text
        # of a hint is left in the project of a student)
        hint_costs = self._hint_costs()
        transferred = hints_log.transferred_levels(self._hints)
        for q in questions:
            q.hints = self._hint_levels_of(q)
            q.hints_used = min(hints_log.used(self._hints, q.question_hash), q.hints)
            # those of them that were taken in another project of the lab (`sre transfer-hints`)
            q.hints_transferred = min(transferred.get(q.question_hash, 0), q.hints_used)
            # what each level costs on the grade elements: every level, taken or not (the cost
            # of a hint is told before it is taken)
            q.hint_costs = hint_costs.get(q.question_hash) if q.hints else None
            # the words of the lab for the text beside the button, when it wrote some (plain
            # text: no fragment is ever in them)
            q.hint_messages = self._hint_messages_for(q, q.hint_costs)
        hints_text = None
        if self._hints_text is not None and any(q.hints for q in questions):
            hints_text = TranslatedText.from_value(self._hints_text, default_language)

        if not (instructor_mode or debug_project):
            # info.json is readable by the students: whatever the instructor() calls returned,
            # no instructor fragment leaves a project that is neither in instructor mode nor a
            # debug project, and of the hints of a question only the levels its student took
            title = strip_instructor(title)
            informations = strip_instructor(informations)
            for q in questions:
                q.title = strip_instructor(q.title)
                q.description = keep_fragments(q.description, instructor=False, hints=q.hints_used)
            user_allowed_states = {state: strip_instructor(desc)
                                   for state, desc in user_allowed_states.items()}
            hints_text = strip_instructor(hints_text)
        else:
            # every level of the hints stays in the description of its question, like the
            # instructor texts (also in a lab that ignores its hints: the instructor view still
            # draws them, and nobody can take one); a hint() anywhere else is shown to nobody
            title = keep_fragments(title, instructor=True, hints=0)
            informations = keep_fragments(informations, instructor=True, hints=0)
            for q in questions:
                q.title = keep_fragments(q.title, instructor=True, hints=0)
            user_allowed_states = {state: keep_fragments(desc, instructor=True, hints=0)
                                   for state, desc in user_allowed_states.items()}
            hints_text = keep_fragments(hints_text, instructor=True, hints=0)

        if all_states_allowed:
            module_allows_user_states = getattr(module_rvlab, 'allow_user_states', False)
            admin_only_states = [
                state for state in user_allowed_states_raw
                if not module_allows_user_states
                or not net_scheme_cls.is_state_user_allowed(state)
            ]
        else:
            admin_only_states = []

        info = InfoLab(lab_name=self.net_scheme.lab_name, lab_hash=self.net_scheme.lab_hash,
                       title=title, machines=info_machines, delay_between_self_grade=delay_between_self_grade,
                       questions=questions, informations=informations,
                       export_kathara_project=export_kathara_project, allow_self_grade=allow_self_grade,
                       debug_project=debug_project,
                       instructor_mode=instructor_mode,
                       # only a debug project says which engine runs it: info.json is what the
                       # student's interface reads, and a student is not told the engine
                       container_engine=self.net_scheme.get_engine_name() if debug_project else '',
                       eval_interval_without_exam_mode=eval_interval_without_exam_mode,
                       eval_before_exit=eval_before_exit,
                       allow_save_restore=allow_save_restore,
                       allow_local_save_restore=allow_local_save_restore,
                       export_schema_pdf=export_schema_pdf,
                       default_language=default_language,
                       user_allowed_states=user_allowed_states,
                       admin_only_states=admin_only_states,
                       network_colors=network_colors,
                       network_shapes=network_shapes,
                       show_nat_network=show_nat_network,
                       nat_network_name=nat_network_name,
                       nat_network_color=nat_network_color,
                       host_network_exploded=host_network_exploded,
                       host_network_edge_relative_length=host_network_edge_relative_length,
                       schema_splines=schema_splines,
                       schema_overlap=schema_overlap,
                       switches=info_switches,
                       cable_networks=cable_networks,
                       show_link_states=link_states_shown(module_rvlab),
                       max_self_grades_in_exam=max_self_grades_in_exam(module_rvlab),
                       hints_text=hints_text)

        info_json = info.to_json()
        info_filename = params.info_filename(self.net_scheme.running_lab_name)

        # always a new file, also when nothing changed in it: see save_lab_info()
        fd, temp_name = tempfile.mkstemp(dir=Path(self.net_scheme.get_public_lab_dir()).parent)
        try:
            with open(fd, "w") as f:
                print(info_json, file=f)
                f.flush()
                os.fsync(f.fileno())
                os.fchmod(f.fileno(), 0o644)
                if os.geteuid() == 0:
                    # root is only dropped temporarily for a lab with privileged machines, and the
                    # Kathara calls above leave the euid at 0: info.json stays sre's
                    os.fchown(f.fileno(), params.sre_uid, -1)
            os.replace(temp_name, info_filename)
        except BaseException:
            # a save that failed (a full disk, a command interrupted) leaves nothing beside the
            # projects: the file that did not become info.json is removed
            with contextlib.suppress(OSError):
                os.unlink(temp_name)
            raise

    def add_error(self, error, category=ErrorCategory.ERROR, step: int = 1):
        if self.step != step:
            return
        log_error(error)
        self._errors.append((category.value, error))

    def add_warning(self, warning, step: int = 1):
        self.add_error(warning, category=ErrorCategory.WARNING, step=step)

    @staticmethod
    def run_tests_on_machine(machine_name, machine, exetests):
        environment = {params.exetests_env_name: exetests}
        code, output = machine.api_object.exec_run([params.exetests_machines_path],
                                                   stdin=False,
                                                   stdout=True,
                                                   stderr=False,
                                                   tty=False,
                                                   environment=environment,
                                                   workdir="/",
                                                   )
        return machine_name, code, output

    def run_tests(self):
        self._tests = {}
        self._section_counter = []
        lab = self.net_scheme.get_lab_from_kathara()
        self._errors = []
        self.load_answers()
        self.load_hints()
        self.load_adjusted_parameters()
        self._eval_date = datetime.datetime.now().isoformat()
        self._container_engine = self.net_scheme.get_engine_name()
        self._sre_version = params.sre_version
        self.load_sources()
        ops_log = self._ops_log()
        ops_log.begin("evaluation")
        switch_console = SwitchConsole(self.net_scheme)

        while self.step <= self.max_step:
            self.reset_before_grade()
            self.grade()
            self.step += 1
            tests = self.get_tests()
            exetests_by_machine = self.get_exetests_strings(self.step)
            if SRE.args.debug and self.step <= self.max_step:
                log_debug(f"Commands step {self.step} (after running grade on step {self.step - 1}):")
                for machine, cmds in exetests_by_machine.items():
                    c = cmds.split(params.exetests_separator)
                    c1 = " - ".join(c)
                    log_debug(f"{machine}: {c1}")

            results = {}
            with ThreadPoolExecutor(
                    max_workers=max(1, min(params.max_docker_concurrency, len(lab.machines)))) as executor:
                futures_to_machines = {
                    executor.submit(
                        Grade0.run_tests_on_machine,
                        machine_name,
                        machine,
                        exetests_by_machine[machine_name],
                    ): machine_name
                    for machine_name, machine in lab.machines.items()
                    if machine_name in exetests_by_machine and len(exetests_by_machine[machine_name]) > 0
                }
                for future in as_completed(futures_to_machines):
                    machine_name = futures_to_machines[future]
                    try:
                        machine_name, code, output = future.result()
                        results[machine_name] = (code, output)
                    except Exception as e:
                        self.add_error(f"error during test execution on machine {machine_name}: {e}", step=self.step)
                        ops_log.op(self.step, machine_name, f"error during test execution: {e}")
                        continue

            for machine_name, (exetests_code, output) in results.items():
                if (machine_name, self.step) not in self._tests:
                    self._tests[(machine_name, self.step)] = {}
                if exetests_code != 0:
                    self.add_error(
                        f"exetests error on {machine_name}: {exetests_by_machine[machine_name]} -- return code {exetests_code}",
                        step=self.step)
                    ops_log.op(self.step, machine_name, f"exetests error: return code {exetests_code}")
                parsed = parse_exetests_output(output)
                for cmd, timeout, result, code in parsed:
                    if code == -2:
                        self.add_error(f"test error on {machine_name}:{self.step}:{cmd} illegal error code",
                                       step=self.step)
                    if code != 0:
                        if not self._allow_errors_in_tests.get((machine_name, self.step, cmd, timeout), False):
                            self.add_error(f"test error on {machine_name}:{cmd} code={code}", step=self.step)
                    self._tests[(machine_name, self.step)][cmd, timeout] = (result, code)
                ops_log.cmds(self.step, machine_name, [(cmd, result, code) for cmd, _timeout, result, code in parsed])
            if SRE.args.debug:
                for machine_name in lab.machines:
                    if (machine_name, self.step) not in self._tests:
                        continue
                    for (cmd, timeout) in self._tests[(machine_name, self.step)]:
                        log_debug(f"machine {machine_name} - step {self.step} - command {cmd} - timeout {timeout}:")
                        result, code = self._tests[(machine_name, self.step)][cmd, timeout]
                        log_debug(result)
                        log_debug(f"-------- exit code {code}\n")

            # console commands of the managed switches (test_switch()), run by sre itself
            for network_name in sorted(n for n, s in self._switch_tests if s == self.step):
                switch_cmds = self._tests.get((network_name, self.step), {})
                entries = []
                for cmd, timeout in list(switch_cmds):
                    result, code = switch_console.run(network_name, cmd)
                    if code != 0 and not self._allow_errors_in_tests.get(
                            (network_name, self.step, cmd, timeout), False):
                        self.add_error(f"test error on switch {network_name}:{cmd} code={code}", step=self.step)
                    switch_cmds[(cmd, timeout)] = (result, code)
                    entries.append((cmd, result, code))
                    if SRE.args.debug:
                        log_debug(f"switch {network_name} - step {self.step} - command {cmd}:")
                        log_debug(result)
                        log_debug(f"-------- exit code {code}\n")
                ops_log.cmds(self.step, OperationsLog.switch(network_name), entries)

            host_step_cmds = self._host_tests.get(self.step, {})
            if host_step_cmds:
                def _run_host_cmd(cmd, t):
                    return (cmd, t, *run_host_command(cmd, t))

                with ThreadPoolExecutor(max_workers=min(params.max_docker_concurrency,
                                                        len(host_step_cmds))) as executor:
                    futures = {executor.submit(_run_host_cmd, cmd, t): (cmd, t)
                               for (cmd, t) in host_step_cmds}
                    for future in as_completed(futures):
                        cmd, t, result, code = future.result()
                        if code != 0:
                            if not self._allow_errors_in_host_tests.get((self.step, cmd, t), False):
                                self.add_error(f"host test error: {cmd} code={code}", step=self.step)
                        self._host_tests[self.step][(cmd, t)] = (result, code)
                        ops_log.cmd(self.step, OperationsLog.HOST, cmd, result, code)
                        if SRE.args.debug:
                            log_debug(f"host - step {self.step} - command {cmd} - timeout {t}:")
                            log_debug(result)
                            log_debug(f"-------- exit code {code}\n")

        if SRE.args.debug and len(self._errors) > 0:
            log_debug(f"{len(self._errors)} errors:\n " + "\n".join(f"[{e[0]}] {e[1]}" for e in self._errors))
        self.compute_total()
        self._mark_self_eval = self.mark_self_eval()
        self._mark_exo_eval = self.mark_exo_eval()
        self._log_grade_results(ops_log)
        # log_error(f"DEBUG _tests at save: {len(self._tests)} machine-step entries")
        # for (machine, step), cmds in self._tests.items():
        #     for (cmd, timeout), (result, code) in cmds.items():
        #         log_error(f"  [{machine}][step={step}] cmd={cmd!r} result_len={len(result)} code={code}")

    def compute_total(self):
        """Accumulate per-scope totals in one pass; BOTH-scope elements contribute to both.

        The grade of a bonus element counts, its max_grade does not; the scope then
        remembers it has bonus elements (its mark is capped at the maximum mark).

        The penalties of the hints are computed first, from the grades as they are now (after
        every :meth:`set_grade`), and stored with each element; a total is the sum of the grades
        less those penalties (so are the marks, computed from the totals).  The grade of an
        element stays the grade obtained.  A total from which a penalty was removed is rounded
        (a sum of hundredths: 3.6, not 3.5999999999999996); any other total is the sum of
        before.

        The total without hints of a scope is the sum of the grades obtained there, what the
        total would be had no hint been taken: kept only for a scope in which a grade element
        has a penalty rule (``None`` otherwise, and for every lab whose hints are free)."""
        for g in self._grade_list:
            g.hint_penalty = self._hint_penalty_of(g)
        self._total_grade_self_eval = 0
        self._total_max_self_eval = 0
        self._total_grade_exo_eval = 0
        self._total_max_exo_eval = 0
        self._bonus_in_self_eval = False
        self._bonus_in_exo_eval = False
        removed_self = removed_exo = False
        obtained_self = obtained_exo = 0
        rule_self = rule_exo = False
        for g in self._grade_list:
            if g.scope & params.SELF_EVAL_SCOPE:
                removed = hint_penalties.removed(g.hint_penalty, params.SELF_EVAL_SCOPE)
                removed_self = removed_self or bool(removed)
                self._total_grade_self_eval += hint_penalties.after(g.grade, removed)
                obtained_self += g.grade
                rule_self = rule_self or hint_penalties.entry_of(g.hint_penalty, params.SELF_EVAL_SCOPE) is not None
                if g.bonus:
                    self._bonus_in_self_eval = True
                else:
                    self._total_max_self_eval += g.max_grade
            if g.scope & params.EXO_EVAL_SCOPE:
                removed = hint_penalties.removed(g.hint_penalty, params.EXO_EVAL_SCOPE)
                removed_exo = removed_exo or bool(removed)
                self._total_grade_exo_eval += hint_penalties.after(g.grade, removed)
                obtained_exo += g.grade
                rule_exo = rule_exo or hint_penalties.entry_of(g.hint_penalty, params.EXO_EVAL_SCOPE) is not None
                if g.bonus:
                    self._bonus_in_exo_eval = True
                else:
                    self._total_max_exo_eval += g.max_grade
        if removed_self:
            self._total_grade_self_eval = round(self._total_grade_self_eval, 6)
        if removed_exo:
            self._total_grade_exo_eval = round(self._total_grade_exo_eval, 6)
        self._total_grade_without_hints_self_eval = obtained_self if rule_self else None
        self._total_grade_without_hints_exo_eval = obtained_exo if rule_exo else None

    def save_tests(self):
        now = datetime.datetime.now()
        if self._exam_json is None:
            exam_path = Path(params.sre_pub_dir) / params.exam_json_name
            try:
                self._exam_json = json.loads(exam_path.read_text())
            except FileNotFoundError:
                pass
            except Exception as e:
                log_error(f"can't read {exam_path}: {e}")
        running_lab_name = self.net_scheme.running_lab_name
        for d1 in self.archive_dirs:
            # an entry with suffixes (params.archive_dir_suffixes): the archive goes to a
            # subdirectory of the day and / or of the project
            where = params.split_archive_dir(d1)
            d = Path(where.directory).expanduser().resolve()
            try:
                if not d.exists():
                    try:
                        os.mkdir(d, 0o700)  # not makedirs: a missing parent stays an error
                        os.chmod(d, 0o700)  # whatever the umask of the caller
                    except FileExistsError:
                        pass  # created meanwhile by another evaluation (sre eval-all)
                else:
                    try:
                        os.listdir(d)  # trigger mount / catch stale handle early
                    except PermissionError:
                        # made closed by a first evaluation under the umask of its caller
                        os.chmod(d, 0o700)
                        os.listdir(d)
                    if stat.S_IMODE(os.stat(d).st_mode) != 0o700:
                        os.chmod(d, 0o700)
                # the day (of `now`, which the name of the archive starts with, or the one the
                # project started), then the project: each made when it is not there yet
                above = []
                for name in params.archive_write_levels(d1, now, running_lab_name)[1]:
                    above.append(d)
                    d = d / name
                    self._archive_level(d)
                filename = d / params.get_archive_name(running_lab_name, now)
                self.save_tests_on_file(str(filename))
            except Exception as e:
                message = f"can't save archive to {d}: {e}"
                log_error(message)
                # in user mode the caller, a student, is told nothing: the host is
                log_to_host(f"{message} (evaluation of {running_lab_name})")
                continue
            if where.by_day and where.by_project:
                # an archive written in the directory of a project changes the time of that
                # directory alone: the directory of the day is given the time of this archive,
                # so that a reader that wants the archives written since some time
                # (archive_summary.scan_archive_dirs(modified_since=)) may leave alone the days
                # nothing was written in since, whatever the day the project started
                try:
                    os.utime(above[-1])
                except OSError as e:
                    log_error(f"can't set the time of {above[-1]} (the archive {filename.name} is saved "
                              f"there; the web site may not list it): {e}")

    @staticmethod
    def _archive_level(directory):
        """The directory of a day, or of a project, of an archive directory: made when it is not
        there, with mode 0700 whatever the umask of who makes it (the first evaluation of a day
        makes the directory every later evaluation of that day writes in: made under the umask
        of a caller, ``umask 777`` left it closed to all of them).  One that is there and that
        its owner cannot use (made that way before) is given the rights of its owner back; any
        other mode an administrator gave it is left."""
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            # the day, or the project, already has an archive
            mode = stat.S_IMODE(os.stat(directory).st_mode)
            if mode & 0o700 != 0o700:
                os.chmod(directory, mode | 0o700)
        else:
            os.chmod(directory, 0o700)

    def save_tests_on_file(self, filename: str):
        if self._archived_files is not None:
            # graded again: the files of the evaluation, not those its project may still have
            files_content = dict(self._archived_files)
        else:
            files_content = self._files_to_archive()
        archive = {
            params.running_lab_name_keyword: self.get_running_lab_name(),
            params.eval_date_keyword: self._eval_date,
            params.re_eval_date_keyword: self._re_eval_date,
            'data_json': self.get_data().to_json(),
            'tests': self.get_tests(),
            'errors': self.get_errors(),
            'answers': self.get_answers(),
            'grade_list': [e.to_dict() for e in self._grade_list],
            'grade_parts': [asdict(p) for p in self._grade_parts],
            'total_grade_self_eval': self._total_grade_self_eval,
            'total_max_self_eval': self._total_max_self_eval,
            'mark_self_eval': self._mark_self_eval,
            'total_grade_exo_eval': self._total_grade_exo_eval,
            'total_max_exo_eval': self._total_max_exo_eval,
            'mark_exo_eval': self._mark_exo_eval,
            'maximum_mark': self._maximum_mark,
            'files': files_content,
        }
        if self._exam_json is not None:
            archive[params.exam_json_keyword] = self._exam_json
        if self._container_engine is not None:
            archive[params.archive_engine_keyword] = self._container_engine
        if self._sre_version is not None:
            archive[params.archive_sre_version_keyword] = self._sre_version
        if self._re_eval_sre_versions is not None:
            archive[params.archive_re_eval_sre_version_keyword] = list(self._re_eval_sre_versions)
        # the sources that graded, those of each re-evaluation, and the digest of those the
        # project was started with: each key only when there is something to tell
        if self._sources is not None:
            archive[params.archive_sources_keyword] = self._sources
        if self._re_eval_sources is not None:
            archive[params.archive_re_eval_sources_keyword] = list(self._re_eval_sources)
        if self._start_sources is not None:
            archive[params.archive_start_sources_keyword] = self._start_sources
        hints = self._hints_for_archive()
        if hints is not None:
            archive[params.archive_hints_keyword] = hints
        archive.update(self._without_hints_for_archive())
        # what the script of the lab adjusted when the project started (no key for a project
        # without it): an evaluation graded again gets the parameters it had
        if self._adjusted_parameters is not None:
            archive[params.archive_adjusted_parameters_keyword] = self._adjusted_parameters
        cctx = zstd.ZstdCompressor(level=6)
        with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=os.path.dirname(filename),
                delete=False
        ) as f:
            with cctx.stream_writer(f) as compressor:
                packed = msgpack.packb(archive, use_bin_type=True)
                compressor.write(packed)
            # f.flush()
            # os.fsync(f.fileno())
            temp_name = f.name
        os.replace(temp_name, filename)
