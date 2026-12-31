"""The flavor and the attributes the ``titles.json`` of a directory gives to its labs.

Two options written by hand in that file (``sre make-titles`` keeps them as they are)::

    "@flavors":    {"static_routing.py": {"network_size": "medium"}, "vlan.py": "random"},
    "@attributes": {"*": {"no_hints": true}, "static_routing.py": {"no_mark_on_self_grade": false}}

``"@flavors"`` (``params.titles_flavors_key``) names the flavor a lab starts with: the name of a
preset of its ``Flavor`` class, or a table of field values.  Such a lab starts without its form.

``"@attributes"`` (``params.titles_attributes_key``) overwrites attributes of the lab file, for
one lab or, under ``"*"`` (``params.titles_all_labs_key``), for every lab of the directory, the
table of a lab winning over it.  Only the attributes of ``params.titles_attribute_kinds`` may
be written there, each with a value of its kind.  One of them names a script
(``params.adjust_parameters_attribute``, :func:`script_fault`): what it is and what it does is in
``adjust_parameters.py``, which is built on this module.

The directory is the one the lab is **named** in (:func:`entry_of`), links not resolved: a
directory that links a lab of another one gives that lab its own settings.

This module reads the dict of a ``titles.json`` and never the file (``utils.load_titles``
does); of SRE it imports ``params``, ``hint_penalties`` and ``hint_messages`` (the grammars of
the attributes of those names; they import ``params`` and ``instructor_text``, which imports
``params`` alone) and ``periods`` (the grammar of a period, standard library only).  A faulty
entry is a :class:`SettingsError`, whose text names the option and the lab: the caller says
which file.
"""
import copy
import dataclasses
import math
import os
import typing

from . import hint_messages, hint_penalties, params, periods


class SettingsError(ValueError):
    """An entry of ``"@flavors"`` or ``"@attributes"`` that cannot be used."""


class _Unset:
    """The value of an attribute a lab file does not set (what `apply` reports as the value
    of before)."""

    def __repr__(self):
        return 'unset'


UNSET = _Unset()


def entry_of(lab_name: str, lab_dir: str) -> tuple[str, str]:
    """``(directory, local name)`` of the lab *lab_name*: the directory whose ``titles.json``
    speaks of it and the name it has there.  *lab_name* is the lab of a running lab name
    (``params.get_lab_name_from_cli_arg``): its path with ``@`` for ``/``, relative to *lab_dir*
    or absolute (a lab started by its path).  A directory lab named by its ``srelab.py`` is the
    entry of its directory.  No link is resolved."""
    path = lab_name.replace('@', '/')
    if not os.path.isabs(path):
        path = os.path.join(lab_dir, path)
    path = os.path.normpath(path)
    if os.path.basename(path) == params.srelab_py_name:
        path = os.path.dirname(path)
    return os.path.dirname(path), os.path.basename(path)


def _option(titles: dict, key: str) -> dict:
    """The table of the option *key* of a ``titles.json`` dict, ``{}`` without the option."""
    if key not in titles:
        return {}
    table = titles[key]
    if not isinstance(table, dict):
        raise SettingsError(f'"{key}" is not a table ({{lab: value}} is expected)')
    return table


#
# The attributes
#

_EXPECTED = {
    params.titles_attribute_bool: "true or false is expected",
    params.titles_attribute_count: "a whole number, 0 or more, is expected",
    params.titles_attribute_positive: "a number above 0 is expected",
    params.titles_attribute_strings: "a list of non-empty strings is expected",
}


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _of_kind(value, kind: str) -> bool:
    if kind == params.titles_attribute_bool:
        return isinstance(value, bool)
    if kind == params.titles_attribute_count:
        return isinstance(value, int) and not isinstance(value, bool) and value >= 0
    if kind == params.titles_attribute_positive:
        return _is_number(value) and value > 0
    if kind == params.titles_attribute_strings:
        return isinstance(value, list) and all(isinstance(item, str) and item.strip() for item in value)
    return False


#: what a script is named by (the suffix of its file)
SCRIPT_SUFFIX = '.py'


def script_fault(value) -> str | None:
    """What is wrong with *value* as the name of a script (the attribute
    ``params.adjust_parameters_attribute``), ``None`` when it may be one: the path of a Python
    file, or ``""`` for no script.  Whether the file is there is not asked here."""
    if not isinstance(value, str):
        return 'the path of a Python script, or "" for none, is expected'
    if value == '':
        return None
    if '\0' in value or value != value.strip() or not value.endswith(SCRIPT_SUFFIX) \
            or os.path.basename(value) == SCRIPT_SUFFIX:
        return f'the path of a Python script (a name ending with {SCRIPT_SUFFIX}), or "" for none, is expected'
    return None


def attribute_fault(name, value) -> str | None:
    """What is wrong with the attribute *name* given *value* in a ``titles.json``, ``None`` when
    it may be set: a name of ``params.titles_attribute_kinds`` with a value of its kind."""
    kind = params.titles_attribute_kinds.get(name)
    if kind is None:
        return (f"{name!r} is not an attribute a {params.titles_file_name} may set "
                f"(one of {', '.join(sorted(params.titles_attribute_kinds))})")
    if kind == params.titles_attribute_hint_penalties:
        # the grammar of the lab attribute, and its own words for what is wrong
        fault = hint_penalties.fault(value)
        return None if fault is None else f"{name} = {value!r}: {fault}"
    if kind == params.titles_attribute_hint_messages:
        fault = hint_messages.fault(value)
        return None if fault is None else f"{name} = {value!r}: {fault}"
    if kind == params.titles_attribute_period:
        fault = periods.fault(value)
        return None if fault is None else f"{name} = {value!r}: {fault}"
    if kind == params.titles_attribute_script:
        fault = script_fault(value)
        return None if fault is None else f"{name} = {value!r}: {fault}"
    if not _of_kind(value, kind):
        return f"{name} = {value!r}: {_EXPECTED[kind]}"
    return None


def _attribute_entries(titles: dict, local_name: str) -> list:
    """``[(key, table)]`` of the tables of ``"@attributes"`` that speak of the lab *local_name*,
    in the order they are applied: the one of every lab, then its own."""
    table = _option(titles, params.titles_attributes_key)
    entries = []
    for key in (params.titles_all_labs_key, local_name):
        entry = table.get(key)
        if entry is None:
            continue
        if not isinstance(entry, dict):
            raise SettingsError(f'"{params.titles_attributes_key}", {key}: {entry!r} is not a table '
                                f'({{attribute: value}} is expected)')
        entries.append((key, entry))
    return entries


def attributes_of(titles: dict, local_name: str) -> dict:
    """The attributes a ``titles.json`` dict overwrites for the lab *local_name*:
    ``{attribute: value}``, those of ``"*"`` then its own, which win; ``{}`` when the file sets
    none.  A :class:`SettingsError` for a name that may not be set there, or a value that is
    not of its kind, in either table: nothing of a faulty entry is applied."""
    result = {}
    for key, entry in _attribute_entries(titles, local_name):
        for name, value in entry.items():
            fault = attribute_fault(name, value)
            if fault is not None:
                raise SettingsError(f'"{params.titles_attributes_key}", {key}: {fault}')
            # a list or a table is copied: what a lab is given is never the object of the file
            result[name] = copy.deepcopy(value) if isinstance(value, (list, dict)) else value
    return result


def apply(module, attributes: dict) -> dict:
    """Set *attributes* (`attributes_of`) on the lab *module*, as if its file said so:
    ``{attribute: (value of before, value)}``, :data:`UNSET` for an attribute the file does not
    set.  To be called right after the import of the module, before anything reads it."""
    changes = {}
    for name, value in attributes.items():
        changes[name] = (getattr(module, name, UNSET), value)
        setattr(module, name, value)
    return changes


#
# The flavor
#

def flavor_fault(value) -> str | None:
    """What is wrong with the shape of a flavor value, ``None`` for the name of a preset or a
    table of field values."""
    if isinstance(value, str):
        return None if value.strip() else "the name of a preset is empty"
    if not isinstance(value, dict):
        return f"{value!r} is neither the name of a preset nor a table of field values"
    for field, field_value in value.items():
        if not isinstance(field, str):
            return f"{field!r} is not the name of a field"
        if isinstance(field_value, bool) or isinstance(field_value, str) or _is_number(field_value):
            continue
        return f"{field} = {field_value!r}: a string, a number, true or false is expected"
    return None


def flavor_of(titles: dict, local_name: str):
    """The flavor a ``titles.json`` dict gives to the lab *local_name*: the name of a preset
    (a string), a table of field values, or ``None`` when the file names none for it (``null``
    is none too).  A :class:`SettingsError` for any other value."""
    value = _option(titles, params.titles_flavors_key).get(local_name)
    if value is None:
        return None
    fault = flavor_fault(value)
    if fault is not None:
        raise SettingsError(f'"{params.titles_flavors_key}", {local_name}: {fault}')
    return value


def _field_fault(name: str, value, hint) -> str | None:
    """What is wrong with *value* for a field of a ``Flavor`` annotated *hint*, ``None`` when
    it suits: the JSON type of the annotation, or one of the values of a ``Literal``.  A field
    with any other annotation takes the value as it is."""
    if typing.get_origin(hint) is typing.Literal:
        choices = typing.get_args(hint)
        # true is 1 for Python: a boolean is no choice of a Literal of numbers
        if any(value == choice and isinstance(value, bool) == isinstance(choice, bool) for choice in choices):
            return None
        return f"{name} = {value!r}: one of {', '.join(repr(choice) for choice in choices)} is expected"
    if hint is bool:
        return None if isinstance(value, bool) else f"{name} = {value!r}: true or false is expected"
    if hint is int:
        if isinstance(value, int) and not isinstance(value, bool):
            return None
        return f"{name} = {value!r}: a whole number is expected"
    if hint is float:
        return None if _is_number(value) else f"{name} = {value!r}: a number is expected"
    if hint is str:
        return None if isinstance(value, str) else f"{name} = {value!r}: a string is expected"
    return None


def build_flavor(flavor_cls, value):
    """``(flavor, preset name)`` of the flavor *value* (`flavor_of`) for the ``Flavor`` class
    *flavor_cls* of a lab (``None``: the lab has none): the preset of that name (a class
    attribute that is a ``Flavor``), or a ``Flavor`` with the fields of the table, the others
    at their defaults; the name is ``None`` for a table.  A :class:`SettingsError` for a lab
    without ``Flavor``, an unknown preset, a name that is no field of the dataclass, or a value
    its field does not take.  ``allowed_by_user()`` is not asked: what a ``titles.json`` says
    is the choice of an instructor, like a preset."""
    if flavor_cls is None:
        raise SettingsError("the lab defines no Flavor class")
    if isinstance(value, str):
        preset = getattr(flavor_cls, value, None)
        if not isinstance(preset, flavor_cls):
            raise SettingsError(f"the Flavor of the lab has no preset named {value!r}")
        return preset, value
    declared = [field.name for field in dataclasses.fields(flavor_cls)]
    unknown = sorted(name for name in value if name not in declared)
    if unknown:
        raise SettingsError(f"{', '.join(unknown)}: not {'a field' if len(unknown) == 1 else 'fields'} of the "
                            f"Flavor of the lab (its fields: {', '.join(declared) or 'none'})")
    try:
        hints = typing.get_type_hints(flavor_cls)
    except Exception:       # an annotation that cannot be read: the values are taken as they are
        hints = {}
    for name, field_value in value.items():
        fault = _field_fault(name, field_value, hints.get(name))
        if fault is not None:
            raise SettingsError(fault)
    try:
        return flavor_cls.from_form_dict(dict(value)), None
    except Exception as e:
        raise SettingsError(f"the Flavor of the lab refuses these values ({type(e).__name__}: {e})")


#
# What `sre make-titles` says of a whole file
#

def problems(titles: dict, labs) -> list:
    """Every fault of the two options of a ``titles.json`` dict that can be told without the
    lab files, as sentences: an option that is no table, an entry that names no lab of *labs*
    (the local names of the labs of the directory), an attribute that may not be set or whose
    value is not of its kind, a flavor that is neither a name nor a table.  Whether a lab has
    the preset or the fields its flavor names is `build_flavor`'s to tell."""
    labs = set(labs)
    faults = []

    def table_of(key):
        try:
            return _option(titles, key)
        except SettingsError as e:
            faults.append(str(e))
            return {}

    for name, value in table_of(params.titles_flavors_key).items():
        if name not in labs:
            faults.append(f'"{params.titles_flavors_key}": {name} is no lab of this directory')
        if value is None:
            continue
        fault = flavor_fault(value)
        if fault is not None:
            faults.append(f'"{params.titles_flavors_key}", {name}: {fault}')
    for key, entry in table_of(params.titles_attributes_key).items():
        if key != params.titles_all_labs_key and key not in labs:
            faults.append(f'"{params.titles_attributes_key}": {key} is no lab of this directory')
        if entry is None:
            continue
        if not isinstance(entry, dict):
            faults.append(f'"{params.titles_attributes_key}", {key}: {entry!r} is not a table '
                          f'({{attribute: value}} is expected)')
            continue
        for name, value in entry.items():
            fault = attribute_fault(name, value)
            if fault is not None:
                faults.append(f'"{params.titles_attributes_key}", {key}: {fault}')
    return faults
