import contextlib
import importlib.util
import io
import json
import os
import sys
import uuid
from pathlib import Path

from .. import adjust_parameters, params, titles_settings
from ..common import TranslatedText
from ..engine.choice import lab_engines
from ..utils import (_iter_labs, _lab_tree, error_quit, user_not_allowed, generate_default_data,
                     offline_net_scheme, lab_module_as_srelab, normalized_weight, declared_lab_weight,
                     is_subtitle_key, subtitle_of, lab_languages, local_run_disabled)


def _import_lab_module(srelab_file: str):
    """Import *srelab_file* under a unique module name so successive imports
    do not clobber each other in ``sys.modules``."""
    lib_path = Path(params.lib_dir).resolve()
    if str(lib_path) not in sys.path:
        sys.path.insert(0, str(lib_path))
    mod_name = f"srelab_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(mod_name, srelab_file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(mod_name, None)
        raise
    return module


def _load_lab(parent_dir_abs: str, lab_local_name: str, settings: dict):
    """Import the lab *lab_local_name* of *parent_dir_abs*: ``(module, lab_path, srelab_file)``,
    *lab_path* being the lab as the lab tree names it (its file, or its directory) and
    *srelab_file* the file imported; the module is ``None`` on an import failure (with a
    warning).

    *settings*: the ``titles.json`` the lab gets its settings from (`_settings_of`).  The
    attributes it overwrites for the lab are set on the module, as every command that imports
    the lab does (``utils.apply_lab_attributes``): what is computed from the module is then
    what the lab is in this directory.  A faulty entry sets nothing here (`_settings_problems`
    tells it)."""
    lab_path = os.path.join(parent_dir_abs, lab_local_name)
    if os.path.isdir(lab_path):
        srelab_file = os.path.join(lab_path, params.srelab_py_name)
    else:
        srelab_file = lab_path
    try:
        module = _import_lab_module(srelab_file)
    except Exception as e:
        print(f"sre make-titles: skipping {srelab_file}: {e}", file=sys.stderr)
        return None, lab_path, srelab_file
    try:
        # (a script named there is relative to the directory of the lab)
        titles_settings.apply(module, adjust_parameters.anchored(
            titles_settings.attributes_of(settings, lab_local_name), parent_dir_abs))
    except titles_settings.SettingsError:
        pass
    _script_problem(module, srelab_file)
    return module, lab_path, srelab_file


def _script_problem(module, srelab_file: str) -> None:
    """Warn of a lab whose script (its attribute ``params.adjust_parameters_attribute``, from
    its file or from the ``titles.json``) cannot be found: every start of the lab is refused.
    The script is never run here: it answers for a user and a project, and there is none.

    Such a script is itself a ``.py`` file of the lab tree, met here like a lab, and what it has
    under that name is its function (``params.adjust_parameters_function``): only a lab names a
    script."""
    if not _is_lab(module):
        return
    try:
        adjust_parameters.script_of(module, srelab_file)
    except adjust_parameters.AdjustError as e:
        print(f"sre make-titles: {srelab_file}: {params.adjust_parameters_attribute}: {e} "
              f"(no project of this lab would start)", file=sys.stderr)


def _settings_of(path: str) -> dict:
    """The ``titles.json`` at *path* as the commands of a lab read it (``utils.load_titles``):
    ``{}`` without a file that holds a JSON object.  Read for the two options written by hand
    that change what a lab is in its directory (``params.titles_flavors_key``,
    ``params.titles_attributes_key``); it says nothing (`_read_existing` warns of the file)."""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _flavor_of_lab(module, lab_local_name: str, settings: dict):
    """``(flavor, problem)`` of the lab *module*: the flavor *settings* (`_settings_of`) gives
    it under ``params.titles_flavors_key``, the one it starts with in this directory, ``None``
    without one; *problem* is why the lab does not take the flavor of its entry (``sre start``
    refuses the lab), as a sentence, the flavor being ``None`` then.  An entry that is neither
    a name nor a table is a fault of the file alone, which ``titles_settings.problems`` tells:
    no flavor and no problem here."""
    try:
        value = titles_settings.flavor_of(settings, lab_local_name)
    except titles_settings.SettingsError:
        return None, None
    if value is None:
        return None, None
    try:
        return titles_settings.build_flavor(getattr(module, 'Flavor', None), value)[0], None
    except titles_settings.SettingsError as e:
        return None, f'"{params.titles_flavors_key}", {lab_local_name}: {e}'


def _settings_problems(titles_file: str, settings: dict, labs, flavor_problems=()):
    """Warn of every fault of the two options written by hand in *settings*, the content of
    *titles_file*: those the file tells alone (``titles_settings.problems``, *labs* being the
    labs of the directory) and *flavor_problems*, those of a flavor its lab does not take.
    Nothing is changed in the file: a lab with a faulty entry is refused by the commands, so
    the entry is to be corrected by hand."""
    for fault in [*titles_settings.problems(settings, labs), *flavor_problems]:
        print(f"sre make-titles: {titles_file}: {fault}", file=sys.stderr)


def _title_of_module(module):
    """The title of the lab *module* as a plain string when only one language is defined,
    otherwise as a plain dict (TranslatedText); ``None`` if the lab has no ``title``
    attribute."""
    if not hasattr(module, 'title'):
        return None
    default_language = getattr(module, 'default_language', 'en')
    tt = TranslatedText.from_value(module.title, default_language)
    if not tt:
        return None
    if len(tt) == 1:
        return next(iter(tt.values()))
    return dict(tt)


def _is_lab(module) -> bool:
    """*module* has what a lab is built from: a helper module of the lab tree has neither."""
    return hasattr(module, 'Data') and hasattr(module, 'NetScheme')


def _build_lab(module, lab_path: str, *, quiet: bool = False, flavor=None):
    """The ``NetScheme`` of the lab *module* built without Docker as ``sre check`` does, for
    *flavor* (the one its directory gives it: `_flavor_of_lab`), else for the default flavor:
    ``(net_scheme, None)``, or ``(None, problem)`` when the lab cannot
    be built here, *problem* being the words of a warning.  With *quiet* what the build prints
    on stderr (the message of an ``error_quit()``) is dropped: the caller owes nothing to that
    build."""
    lab_name = params.get_lab_name_from_cli_arg(lab_path, is_path=True)
    try:
        with contextlib.redirect_stderr(io.StringIO()) if quiet else contextlib.nullcontext():
            with lab_module_as_srelab(module):
                return offline_net_scheme(module, generate_default_data(module, flavor), lab_name), None
    except SystemExit:      # error_quit() of the core library or of the lab: its message is printed
        return None, "the lab cannot be built here"
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"


def _weight_of_module(module, lab_path: str, srelab_file: str, flavor=None):
    """``(weight, net_scheme)`` of the lab *module*, built for *flavor* when its directory gives
    it one (`_build_lab`).  The weight (``params.image_weights``) is
    the one the lab declares itself (``params.lab_weight_attribute``), else the sum of the
    weights of the machines of its ``NetScheme`` built without Docker (``_build_lab``).
    ``None`` for a module without ``Data`` / ``NetScheme`` (not a lab) and, with a warning, when
    the declared value is not a weight or the lab cannot be built here (it stays without
    weight: nothing fails).

    The ``NetScheme`` is given back for what else is read from it (the languages of its text),
    ``None`` when the lab could not be built; a lab that says its weight itself is built for
    that alone, quietly: it owes its weight to no build."""
    try:
        declared = declared_lab_weight(module)
    except ValueError as e:
        print(f"sre make-titles: no weight for {srelab_file}: {e}", file=sys.stderr)
        declared, undeclared = None, False
    else:
        undeclared = declared is None
    if not _is_lab(module):
        return declared, None
    net_scheme, problem = _build_lab(module, lab_path, quiet=not undeclared, flavor=flavor)
    if not undeclared:
        return declared, net_scheme
    if net_scheme is not None:
        try:
            return normalized_weight(net_scheme.get_weight()), net_scheme
        except Exception as e:
            problem = f"{type(e).__name__}: {e}"
    print(f"sre make-titles: no weight for {srelab_file}: {problem}", file=sys.stderr)
    return None, net_scheme


def _languages_of_module(module, net_scheme=None):
    """The languages the lab *module* exists in (``utils.lab_languages``: its own language
    first), those of the text of *net_scheme* counted when the lab could be built; ``None`` for
    a module that is no lab, or that names no language."""
    if not _is_lab(module):
        return None
    return lab_languages(module, getattr(net_scheme, 'informations', None)) or None


def _save_restore_of_module(module):
    """``True`` when the projects of the lab *module* may be saved and restored (its
    ``allow_save_restore`` attribute, read as ``sre save`` reads it); ``None`` for a lab that
    does not allow it and for a module that is no lab."""
    if not _is_lab(module):
        return None
    return True if getattr(module, 'allow_save_restore', False) else None


def _disable_local_run_of_module(module):
    """``True`` when the lab *module* is one students start from the web site only (its
    ``disable_local_run`` attribute, read as ``sre start`` reads it); ``None`` for any other
    lab and for a module that is no lab."""
    if not _is_lab(module):
        return None
    return True if local_run_disabled(module) else None


def _engines_of_module(module, srelab_file: str):
    """The container engines the lab *module* accepts, as a list, when it restricts them
    (``params.lab_engines_attribute``); ``None`` when it accepts all and, with a warning, when
    the attribute is not a list of engines (``sre check`` and ``sre start`` refuse that lab)."""
    try:
        engines = lab_engines(module)
    except ValueError as e:
        print(f"sre make-titles: no engines for {srelab_file}: {e}", file=sys.stderr)
        return None
    return None if engines is None else list(engines)


def _read_existing(path: str) -> dict:
    """The ``titles.json`` already at *path*, in its order: ``{}`` when there is none, or (with
    a warning) when it is not a JSON object.  A key written more than once is warned about:
    JSON reads its last value only, at the place of the first (two subtitles written under the
    same key give one)."""
    repeated: list = []

    def pairs(items):
        seen = set()
        for key, _ in items:
            if key in seen and key not in repeated:
                repeated.append(key)
            seen.add(key)
        return dict(items)

    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f, object_pairs_hook=pairs)
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as e:
        print(f"sre make-titles: ignoring unreadable {path}: {e}", file=sys.stderr)
        return {}
    if not isinstance(data, dict):
        print(f"sre make-titles: ignoring {path}: not a JSON object", file=sys.stderr)
        return {}
    for key in repeated:
        hint = (f' (each subtitle needs a key of its own: "{params.titles_subtitle_prefix} 1", '
                f'"{params.titles_subtitle_prefix} 2"…)') if is_subtitle_key(key) else ''
        print(f"sre make-titles: {path}: the key {key!r} is written more than once, "
              f"only its last value is read{hint}", file=sys.stderr)
    return data


def _is_title(value) -> bool:
    """Whether *value*, the value of an entry of a ``titles.json``, is a title: a non-empty string
    or a non-empty ``{language: text}`` table (``null`` lists the entry for its place alone)."""
    return isinstance(value, (dict, str)) and bool(value)


def _merge_titles(existing: dict, found: dict, parent_dir_abs: str, subdirs=(), weights=None,
                  engines=None, languages=None, save_restore=None, disable_local_run=None,
                  keep_titles: bool = False) -> dict:
    """The new content of the ``titles.json`` of *parent_dir_abs*: the options (the keys starting
    with ``params.titles_reserved_prefix``) first, as they were (an unknown ``@sort`` value is
    warned about) but for the weights of the labs (``params.titles_weights_key``), the
    engines they accept (``params.titles_engines_key``), the languages they exist in
    (``params.titles_languages_key``), those whose projects may be saved and restored
    (``params.titles_save_restore_key``) and those students start from the web site only
    (``params.titles_disable_local_run_key``), which are computed and never written by
    hand: those of the file are dropped and *weights* (``{local name: weight}`` of the labs
    found now), then *engines* (``{local name: [engine, ...]}`` of the labs that restrict them),
    then *languages* (``{local name: [code, ...]}``), then *save_restore* (``{local name: True}``
    of the labs that allow it), then *disable_local_run* (``{local name: True}`` of the labs
    that set it)
    take their place, last of the options, when there are some; then the entries already there, in their order (a manual order survives a
    rerun), when they still name a lab or a sub-directory of the directory, with the title
    *found* now when the lab has one, else as they were (a title written by hand, a lab that
    lost its ``title``, a sub-directory); then the labs *found* that were not listed, by name.
    With *keep_titles* (``--keep-titles``) an entry that already has a title (``_is_title``)
    keeps it, whatever the lab says: only the entries without one (``null``, ``""``) take the
    title *found*, at their place.

    The subtitles of the manual order (``utils.is_subtitle_key``) are no option of that first
    block: their place among the entries is what they say, so each one stays where it is, as it
    is (one whose value is no text is warned about: ``sre list`` ignores it).  The labs appended
    at the end are thus in the last group of the file.

    *subdirs* (``--directories``: the sub-directories of the lab tree) not listed yet are added
    without title (``null``: shown by their name until a title is written by hand), by name,
    right after the last sub-directory entry of the file, else before its first entry: a fresh
    file lists the sub-directories then the labs, as the lab tree shows them, and the order of
    the entries already there, the labs among themselves and the sub-directories among
    themselves, is never changed.  In a file with subtitles, "the file" is here its last group
    (what follows the last subtitle), the one the lab tree shows the unlisted sub-directories
    in: the tree shown is the same before and after."""
    labs_on_disk = {name for _, name in _iter_labs(parent_dir_abs, include_exam_only_labs=True,
                                                   recursive=False)}
    titles_file = os.path.join(parent_dir_abs, params.titles_file_name)

    def is_subdirectory(key):
        return (not key.startswith(params.titles_reserved_prefix) and key not in labs_on_disk
                and os.path.isdir(os.path.join(parent_dir_abs, key)))

    def is_option(key):
        return key.startswith(params.titles_reserved_prefix) and not is_subtitle_key(key)

    merged: dict = {}
    for key, value in existing.items():
        if is_option(key) and key not in _COMPUTED_OPTIONS:
            if key == params.titles_sort_key and value not in params.titles_sort_modes:
                print(f"sre make-titles: {titles_file}: "
                      f"unknown {key} value {value!r} (one of {', '.join(params.titles_sort_modes)} "
                      f"expected, the value is kept)", file=sys.stderr)
            merged[key] = value
    if weights:
        merged[params.titles_weights_key] = dict(weights)
    if engines:
        merged[params.titles_engines_key] = dict(engines)
    if languages:
        merged[params.titles_languages_key] = dict(languages)
    if save_restore:
        merged[params.titles_save_restore_key] = dict(save_restore)
    if disable_local_run:
        merged[params.titles_disable_local_run_key] = dict(disable_local_run)
    for key, value in existing.items():
        if is_subtitle_key(key):
            if subtitle_of(key, value) is None:
                print(f"sre make-titles: {titles_file}: the subtitle {key!r} has no text (a string or "
                      f"a {{language: text}} table is expected): it is ignored, the key is kept",
                      file=sys.stderr)
            merged[key] = value
        elif key.startswith(params.titles_reserved_prefix):
            continue
        elif key in labs_on_disk or os.path.isdir(os.path.join(parent_dir_abs, key)):
            merged[key] = value if keep_titles and _is_title(value) else found.get(key, value)
    for key in sorted(found):
        if key not in merged:
            merged[key] = found[key]
    # a name starting with the reserved prefix would be read as an option: never written
    missing = sorted(d for d in subdirs
                     if d not in merged and not d.startswith(params.titles_reserved_prefix))
    if not missing:
        return merged
    keys = list(merged)
    position = sum(1 for key in keys if is_option(key))
    for index, key in enumerate(keys):
        # a subtitle starts a group: the sub-directory entries before it are those of another one
        if is_subdirectory(key) or subtitle_of(key, merged[key]) is not None:
            position = index + 1
    return {key: merged.get(key) for key in keys[:position] + missing + keys[position:]}


# the options `sre make-titles` computes from the labs: those of the file are never kept
_COMPUTED_OPTIONS = (params.titles_weights_key, params.titles_engines_key, params.titles_languages_key,
                     params.titles_save_restore_key, params.titles_disable_local_run_key)


def _write_json_atomic(path: str, data: dict):
    """Write *data* in its order (the languages of a title sorted)."""
    ordered = {key: dict(sorted(value.items())) if isinstance(value, dict) else value
               for key, value in data.items()}
    tmp = f"{path}.tmp"
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(ordered, f, ensure_ascii=False, indent=2)
        f.write('\n')
    os.replace(tmp, path)


def _update_titles_file(target: str, found: dict, parent_dir_abs: str, *, always: bool,
                        subdirs=(), weights=None, engines=None, languages=None, save_restore=None,
                        disable_local_run=None, keep_titles: bool = False) -> bool:
    """Merge the titles *found*, the *weights* computed, the *engines* the labs accept, the
    *languages* they exist in, the labs that allow *save_restore*, those that set
    *disable_local_run* (and, with
    ``--directories``, the sub-directories *subdirs*) into *target* and write it: always, or only when the result has
    something or the file already exists (the recursive scan creates no empty file).  With
    *keep_titles* the titles already in *target* are kept (``_merge_titles``).  The
    sub-directories of *subdirs* left without a title are named on the report line: the titles
    to write by hand."""
    merged = _merge_titles(_read_existing(target), found, parent_dir_abs, subdirs, weights, engines, languages,
                           save_restore, disable_local_run, keep_titles=keep_titles)
    if not always and not merged and not os.path.exists(target):
        return False
    _write_json_atomic(target, merged)
    count = sum(1 for key in merged if not key.startswith(params.titles_reserved_prefix))
    untitled = [d for d in sorted(subdirs) if d in merged and not _is_title(merged[d])]
    note = f" (sub-directories without a title: {', '.join(untitled)})" if untitled else ''
    print(f"wrote {count} title(s) to {target}{note}", file=sys.stderr)
    return True


def action_make_titles(directory: str, output_file: str | None, recursive: bool,
                       directories: bool = False, keep_titles: bool = False):
    """``sre make-titles``; *keep_titles* (``--keep-titles``): the titles already written in
    the files are kept, only the entries without one get the title of their lab."""
    user_not_allowed()

    directory_abs = os.path.abspath(directory)
    if not os.path.isdir(directory_abs):
        error_quit(f"directory '{directory}' does not exist")

    # The titles found, per parent directory: every directory holding labs is visited, titled
    # or not, so that its titles.json (its options, its order, its stale entries) is updated.
    # The weights of the labs, the engines of those that restrict them, the languages they
    # exist in, those that allow save / restore and those students start from the web site only
    # go the same way.
    grouped: dict[str, dict] = {}
    weights_of: dict[str, dict] = {}
    engines_of: dict[str, dict] = {}
    languages_of: dict[str, dict] = {}
    save_restore_of: dict[str, dict] = {}
    disable_local_run_of: dict[str, dict] = {}
    # The flavor and the attributes a titles.json gives its labs (two options written by hand,
    # kept as they are): each lab is looked at as it is in its directory, with the attributes
    # overwritten there and for the flavor it starts with.  They are read in the file the labs
    # will be listed in: the one of their directory, or the one of -o.
    settings_of: dict[str, dict] = {}       # titles file -> its content
    labs_of: dict[str, list] = {}           # titles file -> the labs it speaks of
    flavor_problems_of: dict[str, list] = {}
    for parent_dir_abs, lab_local_name in _iter_labs(
        directory_abs, include_exam_only_labs=True, recursive=recursive
    ):
        found = grouped.setdefault(parent_dir_abs, {})
        titles_file = output_file if output_file is not None else os.path.join(parent_dir_abs,
                                                                                params.titles_file_name)
        if titles_file not in settings_of:
            settings_of[titles_file] = _settings_of(titles_file)
        settings = settings_of[titles_file]
        labs_of.setdefault(titles_file, []).append(lab_local_name)
        module, lab_path, srelab_file = _load_lab(parent_dir_abs, lab_local_name, settings)
        if module is None:
            continue
        title = _title_of_module(module)
        if title is not None:
            found[lab_local_name] = title
        flavor, flavor_problem = _flavor_of_lab(module, lab_local_name, settings)
        if flavor_problem is not None:
            flavor_problems_of.setdefault(titles_file, []).append(flavor_problem)
        weight, net_scheme = _weight_of_module(module, lab_path, srelab_file, flavor)
        if weight is not None:
            weights_of.setdefault(parent_dir_abs, {})[lab_local_name] = weight
        engines = _engines_of_module(module, srelab_file)
        if engines is not None:
            engines_of.setdefault(parent_dir_abs, {})[lab_local_name] = engines
        languages = _languages_of_module(module, net_scheme)
        if languages is not None:
            languages_of.setdefault(parent_dir_abs, {})[lab_local_name] = languages
        if _save_restore_of_module(module):
            save_restore_of.setdefault(parent_dir_abs, {})[lab_local_name] = True
        if _disable_local_run_of_module(module):
            disable_local_run_of.setdefault(parent_dir_abs, {})[lab_local_name] = True
    for titles_file, settings in sorted(settings_of.items()):
        _settings_problems(titles_file, settings, labs_of[titles_file], flavor_problems_of.get(titles_file, ()))

    # -d: the sub-directories each titles.json names, those of the lab tree (a lab lies below
    # them: what `sre list --with-titles` lists); with -r the directories holding
    # sub-directories only (the lab root) get their file too.
    subdirs_of: dict[str, list] = {}
    if directories:
        tree = _lab_tree(directory_abs, include_exam_only_labs=True)
        if recursive:
            subdirs_of = {dirpath: subdirs for dirpath, (subdirs, _labs) in tree.items()}
            for dirpath in subdirs_of:
                grouped.setdefault(dirpath, {})
        else:
            subdirs_of = {directory_abs: tree.get(directory_abs, ([], []))[0]}

    if output_file is not None:
        # -o: every title into a single file (-o is never recursive: one directory)
        found = {}
        for entries in grouped.values():
            found.update(entries)
        weights = {}
        for entries in weights_of.values():
            weights.update(entries)
        engines = {}
        for entries in engines_of.values():
            engines.update(entries)
        languages = {}
        for entries in languages_of.values():
            languages.update(entries)
        save_restore = {}
        for entries in save_restore_of.values():
            save_restore.update(entries)
        disable_local_run = {}
        for entries in disable_local_run_of.values():
            disable_local_run.update(entries)
        _update_titles_file(output_file, found, directory_abs, always=True,
                            subdirs=subdirs_of.get(directory_abs, ()), weights=weights, engines=engines,
                            languages=languages, save_restore=save_restore,
                            disable_local_run=disable_local_run, keep_titles=keep_titles)
        return

    if not recursive:
        target = os.path.join(directory_abs, params.titles_file_name)
        _update_titles_file(target, grouped.get(directory_abs, {}), directory_abs, always=True,
                            subdirs=subdirs_of.get(directory_abs, ()), weights=weights_of.get(directory_abs),
                            engines=engines_of.get(directory_abs), languages=languages_of.get(directory_abs),
                            save_restore=save_restore_of.get(directory_abs),
                            disable_local_run=disable_local_run_of.get(directory_abs),
                            keep_titles=keep_titles)
        return

    written = 0
    for parent_dir_abs, found in sorted(grouped.items()):
        target = os.path.join(parent_dir_abs, params.titles_file_name)
        written += _update_titles_file(target, found, parent_dir_abs, always=False,
                                       subdirs=subdirs_of.get(parent_dir_abs, ()),
                                       weights=weights_of.get(parent_dir_abs),
                                       engines=engines_of.get(parent_dir_abs),
                                       languages=languages_of.get(parent_dir_abs),
                                       save_restore=save_restore_of.get(parent_dir_abs),
                                       disable_local_run=disable_local_run_of.get(parent_dir_abs),
                                       keep_titles=keep_titles)
    if not written:
        print(f"no title found under {directory_abs}", file=sys.stderr)
