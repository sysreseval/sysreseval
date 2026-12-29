import ast
import ctypes
import os
import random
import sys
import time
import warnings
from pathlib import Path

from .. import image_prune, params
from ..engine import EngineError, allowed_engine_names, copy_image, get_engine, image_sources, source_engine
from ..params import SRE
from ..progress import PRELOAD_REASON_SPACE, emit_preload
from ..sizes import size_text
from ..utils import user_not_allowed, error_quit

# What names an image in a lab file.  The file is parsed (ast), never imported, and two things are read:
# - every call of the helper, wherever it is written: `"image": sre_docker_image("init13")`, but also
#   `SCAN_IMAGE = sre_docker_image("scan13")` used later in the specs, `spec['image'] = sre_docker_image(...)`,
#   `default_image = sre_docker_image("base12")`;
# - an image given as a plain string where an image is expected: the 'image' key of a dict, the `image=`
#   keyword of Machine(...) / dict(...), `spec['image'] = ...`, the lab attribute `default_image`; the
#   string itself or a name of the file it was assigned to.
_IMAGE_KEY = 'image'
_IMAGE_FUNCTION = 'sre_docker_image'
_IMAGE_FUNCTION_ARGUMENT = 'image_name'
_IMAGE_KEYWORD_CALLS = ('Machine', 'dict')
_DEFAULT_IMAGE_ATTRIBUTE = 'default_image'


def _collect_py_files(paths: list[str]) -> list[Path]:
    """Return all .py files reachable from the given paths (files or directories)."""
    result = []
    for p_str in paths:
        p = Path(p_str)
        if not p.exists():
            error_quit(f"'{p_str}' does not exist")
        if p.is_file():
            if p.suffix == '.py':
                result.append(p)
            else:
                error_quit(f"'{p_str}' is not a .py file")
        elif p.is_dir():
            result.extend(sorted(p.rglob('*.py')))
        else:
            error_quit(f"'{p_str}' is neither a file nor a directory")
    return result


def _name_of(node: ast.expr) -> str | None:
    """``f`` of ``f`` and of ``x.y.f``: the name a call is made by."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _string_of(node: ast.expr | None) -> str | None:
    """The value of a string literal, None for anything else."""
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _helper_image(call: ast.Call) -> str | None:
    """The image a ``sre_docker_image(...)`` call gives: the default image without argument (or with
    an empty name), None when the argument is not a string literal (a name computed at run time)."""
    arguments = call.args + [keyword.value for keyword in call.keywords]
    if not arguments:
        return params.default_docker_image
    if len(arguments) != 1 or (call.keywords and call.keywords[0].arg != _IMAGE_FUNCTION_ARGUMENT):
        return None
    name = _string_of(arguments[0])
    if name is None:
        return None
    return params.sre_docker_image(name) if name else params.default_docker_image


def _literal_images(node: ast.expr, assigned: dict[str, list[ast.expr]], seen: frozenset = frozenset()) -> set[str]:
    """The images an expression given as an image stands for, as far as the file writes them as
    plain strings: the string, a name (through what the file assigns to it, ``seen`` stopping a
    cycle), each side of ``a if c else b`` and of ``a or b``.  Nothing for a computed value (an
    f-string, a call: the calls of the helper are collected on their own)."""
    text = _string_of(node)
    if text is not None:
        return {text} if text else set()
    if isinstance(node, ast.Name):
        if node.id in seen:
            return set()
        parts = [_literal_images(value, assigned, seen | {node.id}) for value in assigned.get(node.id, ())]
    elif isinstance(node, ast.IfExp):
        parts = [_literal_images(side, assigned, seen) for side in (node.body, node.orelse)]
    elif isinstance(node, ast.BoolOp):
        parts = [_literal_images(value, assigned, seen) for value in node.values]
    else:
        parts = []
    return set().union(*parts)


def _images_of_tree(tree: ast.AST) -> set[str]:
    """The images named by a parsed lab file (see the comment at the top of the module)."""
    images = set()
    assigned = {}       # name -> the expressions the file assigns to it, in any scope
    values = []         # the expressions given as an image
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            function = _name_of(node.func)
            if function == _IMAGE_FUNCTION:
                image = _helper_image(node)
                if image is not None:
                    images.add(image)
            elif function in _IMAGE_KEYWORD_CALLS:
                values += [keyword.value for keyword in node.keywords if keyword.arg == _IMAGE_KEY]
        elif isinstance(node, ast.Dict):
            values += [value for key, value in zip(node.keys, node.values) if _string_of(key) == _IMAGE_KEY]
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                if isinstance(target, ast.Name):
                    assigned.setdefault(target.id, []).append(node.value)
                    if target.id == _DEFAULT_IMAGE_ATTRIBUTE:
                        values.append(node.value)
                elif isinstance(target, ast.Subscript) and _string_of(target.slice) == _IMAGE_KEY:
                    values.append(node.value)
    for value in values:
        images |= _literal_images(value, assigned)
    return images


def _extract_images_from_file(path: Path, unread: list | None = None) -> set[str]:
    """The docker images named by a lab source file.  The file is parsed, never imported; one that
    does not parse names nothing (it could not be started either) and is reported on stderr.
    *unread*: a list that gets the path of such a file: who removes the images no lab names
    must know that the images of one lab are not known."""
    try:
        source = path.read_text(errors='replace')
    except OSError as e:
        print(f"warning: cannot read '{path}': {e}", file=sys.stderr)
        if unread is not None:
            unread.append(str(path))
        return set()
    try:
        with warnings.catch_warnings():
            # a SyntaxWarning of the lab (an invalid escape sequence in one of its strings) is not
            # for the stderr of this command, which the web agent reads
            warnings.simplefilter('ignore')
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError) as e:
        line = getattr(e, 'lineno', None)
        reason = f"{getattr(e, 'msg', None) or e}" + (f" (line {line})" if line else "")
        print(f"warning: cannot parse '{path}': {reason}", file=sys.stderr)
        if unread is not None:
            unread.append(str(path))
        return set()
    return _images_of_tree(tree)


def _pull_image(image: str, engine_name: str | None = None) -> bool:
    """Pull a single image into the store of the engine *engine_name* (the default engine of
    the host without a name). Return True on success, False on failure."""
    where = f" ({engine_name})" if engine_name else ""
    print(f"  pulling {image}{where} …", flush=True)
    pulled, output = get_engine(engine_name).pull_image(image)
    if not pulled:
        print(f"  ERROR pulling {image}{where}:\n{output}", file=sys.stderr)
        return False
    return True


def _copy_image(image: str, source_name: str, engine_name: str | None = None) -> bool:
    """Copy a single image from the store of the engine *source_name* of this host into the
    store of *engine_name* (the default engine of the host without a name).  True when the
    store then holds the image, False otherwise (the caller pulls it)."""
    target_name = engine_name if engine_name is not None else params.host_container_engine()
    print(f"  copying {image} from {source_name} to {target_name} …", flush=True)
    target = get_engine(engine_name)
    copied, output = copy_image(image, source_engine(source_name), target)
    if copied and not _holds(target, image):
        copied, output = False, f"the store of {target_name} does not hold the image after the copy"
    if not copied:
        print(f"  ERROR copying {image} from {source_name} to {target_name}:\n{output}", file=sys.stderr)
    return copied


def _holds(engine, image: str) -> bool:
    """Whether the store of *engine* holds *image*.  False for a store that cannot be asked: what
    is then tried on it, the pull, says why."""
    try:
        return engine.has_image(image)
    except EngineError:
        return False


def _already_there(image: str, engine_name: str | None, why: str = "") -> bool:
    """Whether the store of the engine already holds *image*, which is then left as it is:
    with `--from-other-stores` (a pull would download again the layers of an image that came by
    a copy), and when there is no space left for a download (*why*)."""
    if not _holds(get_engine(engine_name), image):
        return False
    where = f" ({engine_name})" if engine_name else ""
    print(f"  {image}{where}: already there{why}", flush=True)
    return True


def _copied_from_another_store(image: str, engine_name: str | None, unreachable: dict) -> bool:
    """`--from-other-stores`: whether the store of another engine of this host gave *image*
    (the first that has it and whose copy works).  False when no store of the host has the
    image or no copy worked: the image is then pulled, as without the option."""
    return any(_copy_image(image, source_name, engine_name)
               for source_name in image_sources(image, engine_name, unreachable))


def _min_free_space() -> int:
    """`--min-free-space SIZE`, in bytes (0: no check).  Read strictly: only a positive
    integer turns the check on."""
    asked = getattr(SRE.args, 'min_free_space', 0)
    return asked if isinstance(asked, int) and not isinstance(asked, bool) and asked > 0 else 0


def _free_space(directory: str) -> int | None:
    """The bytes free on the file system of *directory*, or of the nearest directory above it
    that exists (a store that holds nothing yet); None when they are not known."""
    path = os.path.abspath(directory)
    while True:
        try:
            there = os.statvfs(path)
            return there.f_bavail * there.f_frsize
        except FileNotFoundError:
            path = os.path.dirname(path)
        except OSError:
            return None


class _Space:
    """Whether the stores of the host may still get images: each needs *minimum* bytes free on
    the file system it is on, looked at before each image (the one before it has taken its part)."""

    def __init__(self, minimum: int):
        self.minimum = minimum
        self._directories = {}      # engine name -> where its store is (None: not known)

    def lacking(self, engine_name: str | None) -> str:
        """What is free and what is asked, when there is less; '' when there is enough, and when
        it is not known (said once): the image is then downloaded, as without the option."""
        if not self.minimum:
            return ''
        if engine_name not in self._directories:
            directory = get_engine(engine_name).store_directory()
            if directory is None or _free_space(directory) is None:
                directory = None
                where = f" ({engine_name})" if engine_name else ""
                print(f"  warning: the free space of the image store{where} is not known: not checked", file=sys.stderr)
            self._directories[engine_name] = directory
        directory = self._directories[engine_name]
        free = None if directory is None else _free_space(directory)
        if free is None or free >= self.minimum:
            return ''
        return f"{size_text(free)} free on {directory}, {size_text(self.minimum)} asked"


def _uid_ranges() -> int:
    """`--uid-ranges N`: how many uid ranges are prepared for each image (0: none).  Read
    strictly: only a positive integer turns the preparation on."""
    asked = getattr(SRE.args, 'uid_ranges', 0)
    return asked if isinstance(asked, int) and not isinstance(asked, bool) and asked > 0 else 0


def _prepare_uid_ranges(image: str, count: int, engine_name: str | None = None) -> bool:
    """Have the engine *engine_name* make *image* ready for its first *count* uid ranges
    (``Engine.prepare_uid_ranges``).  A failure is told and is no error of the preload: the
    first project of a range then waits for it, as without the option."""
    where = f" ({engine_name})" if engine_name else ""
    print(f"  preparing {image} for {count} uid range(s){where} …", flush=True)
    prepared, output = get_engine(engine_name).prepare_uid_ranges(image, count)
    if not prepared:
        print(f"  warning: {image}{where}: its uid ranges are not prepared:\n{output}", file=sys.stderr)
    return prepared


def _engines_to_preload() -> list:
    """The engines whose store gets the images: those named with `--engine` (once or several
    times, in the order given; the host must allow each), else every engine the host allows.
    `[None]` for a host with one engine and no name given: the default engine, named nowhere
    in the output."""
    allowed = allowed_engine_names()
    asked = getattr(SRE.args, 'engine', None)
    if asked:
        names = list(dict.fromkeys([asked] if isinstance(asked, str) else asked))
        for name in names:
            if name not in allowed:
                error_quit(f"this host does not allow the engine {name} (it allows: {', '.join(allowed)})")
        return names
    return [None] if len(allowed) == 1 else list(allowed)


def _asked(option: str) -> bool:
    """Whether the flag *option* was given.  Read strictly: only True turns it on."""
    return getattr(SRE.args, option, False) is True


def _kept_lab_paths() -> list:
    """`--keep-labs PATH`, once or several times: the lab files whose images are kept by a
    prune without being downloaded."""
    asked = getattr(SRE.args, 'keep_labs', None)
    return [path for path in asked if isinstance(path, str)] if isinstance(asked, (list, tuple)) else []


def _directory_of_the_same_file_system(directory: str) -> int | None:
    """A descriptor on *directory*, or on the nearest directory above it that this process may
    open and that is on the same file system (the store of a Docker daemon is root's alone, and
    this command runs as the account); None when there is none."""
    path = os.path.abspath(directory)
    try:
        device = os.stat(path).st_dev
    except OSError:
        return None
    while True:
        try:
            return os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            parent = os.path.dirname(path)
            try:
                if parent == path or os.stat(parent).st_dev != device:
                    return None
            except OSError:
                return None
            path = parent


def _written(directory: str | None):
    """Have the file system of *directory* count what was just removed from it: some give the
    blocks of a removed file back only once they have written that (btrfs), and the free space
    read before then is the one of before the removal."""
    if not directory:
        return
    descriptor = _directory_of_the_same_file_system(directory)
    if descriptor is None:
        return
    try:
        ctypes.CDLL(None, use_errno=True).syncfs(descriptor)
    except (OSError, AttributeError):   # no such call on this system: the figure may be low
        pass
    finally:
        os.close(descriptor)


def _remove_image(engine, image) -> tuple[bool, str]:
    """Remove *image* from the store of *engine*, never by force: ``(whether it is gone, the
    refusal of the engine)``.  It goes name after name (the store removes an image with its
    last name), and stops at the first refusal."""
    for reference in image_prune.references_to_remove(image):
        removed, said = engine.remove_image(reference)
        if not removed:
            return False, said or "the engine did not say why"
    return True, ""


def _prune_store(engine_name: str | None, kept: set, patterns: tuple, progress: bool, dry_run: bool = False) -> bool:
    """`--prune` / `--prune-only` for one engine: remove from its store the images no lab file
    names, that no container was made from and that ``images_kept_by_prune`` does not keep.
    False when the store could not be listed: nothing is then removed from it.

    *dry_run*: those images are only told, none is removed; and a store that something would
    have to be started for (a virtual machine that is down) is left out, since a dry run starts
    nothing either."""
    where = f" ({engine_name})" if engine_name else ""
    print(f"The images no lab uses{where}, dry run: none is removed …" if dry_run
          else f"Removing the images no lab uses{where} …", flush=True)
    try:
        engine = get_engine(engine_name)
        if dry_run and not engine.store_is_up():
            print(f"  not listed{where}: the store does not run, and a dry run starts nothing "
                  "(the removal itself starts it)", flush=True)
            return True
        stored = engine.stored_images()
    except EngineError as e:
        said = f"the images of the store{where} cannot be listed, none is removed: {e}"
        print(f"  ERROR {said}", file=sys.stderr)
        if progress:
            emit_preload("prune_error", text=said)
        return False
    selection = image_prune.select(stored, kept, patterns)
    for image in selection.in_use:
        print(f"  kept (in use): {image_prune.label(image)}")
    for image, pattern in selection.by_pattern:
        print(f"  kept (images_kept_by_prune, {pattern}): {image_prune.label(image)}")
    kept_counts = [f"{count} {what}" for count, what in ((len(selection.in_use), "in use"),
                                                         (len(selection.by_pattern), "kept by images_kept_by_prune")) if count]
    if dry_run:
        for image in selection.to_remove:
            name = image_prune.label(image)
            if progress:
                emit_preload("would_prune", image=name)
            print(f"  would be removed: {name}", flush=True)
        print(f"  {', '.join([f'{len(selection.to_remove)} image(s) would be removed'] + kept_counts)}{where}", flush=True)
        if progress:
            emit_preload("pruned", dry_run=True, would_remove=len(selection.to_remove), removed=0,
                         in_use=len(selection.in_use), kept=len(selection.by_pattern), not_removed=0, freed=0)
        return True
    directory = engine.store_directory() if selection.to_remove else None
    before = _free_space(directory) if directory else None
    removed = not_removed = 0
    for image in selection.to_remove:
        name = image_prune.label(image)
        if progress:
            emit_preload("prune", image=name)
        gone, said = _remove_image(engine, image)
        if gone:
            removed += 1
            print(f"  removed: {name}", flush=True)
        else:
            not_removed += 1
            print(f"  not removed: {name}: {said}", flush=True)
    freed = 0
    if removed and before is not None:
        _written(directory)
        after = _free_space(directory)
        freed = max(0, after - before) if after is not None else 0
    counts = [f"{removed} image(s) removed" + (f", {size_text(freed)} freed" if freed else "")]
    counts += ([f"{not_removed} not removed"] if not_removed else []) + kept_counts
    print(f"  {', '.join(counts)}{where}", flush=True)
    if progress:
        emit_preload("pruned", removed=removed, in_use=len(selection.in_use), kept=len(selection.by_pattern),
                     not_removed=not_removed, freed=freed)
    return True


def action_preload_images():
    """``--progress``: the steps are also written as JSON lines on stderr (``progress.emit_preload``)
    for the web agent, which runs the preload of its host when the portal lets it; the output
    on stdout and the exit status are the same with or without it.

    ``--min-free-space``: an image is neither downloaded nor copied into a store whose file
    system has less than that free (a disk filled by a preload stops the projects that run).  One
    that is missing then is an error of the command; one the store has is left as it is.

    ``--prune``: once the images are there, the images no lab file names are removed from each
    store served (the old versions), but those a container was made from and those
    ``images_kept_by_prune`` of ``params.py`` keeps; then the images no space was left for
    are tried once more.  ``--prune-only``: that removal alone.  ``--keep-labs``: lab files
    whose images are kept too.  Nothing is removed when a lab file could not be read: its
    images are not known.

    ``--dry-run`` (with one of the two): the images that would be removed are only told.
    Nothing changes on the host: no download, no copy, no uid range, no removal, and nothing is
    started to list a store."""
    user_not_allowed()

    random_delay = SRE.args.random_delay
    paths = SRE.args.paths
    progress = SRE.args.progress
    # the registry is only asked for the images no store of this host has
    from_other_stores = getattr(SRE.args, 'from_other_stores', False) is True
    prune_only = _asked('prune_only')
    prune = prune_only or _asked('prune')
    dry_run = prune and _asked('dry_run')
    removal_only = prune_only or dry_run    # nothing is downloaded, copied nor prepared
    engines = _engines_to_preload()
    patterns = ()
    if prune:
        try:    # before anything is downloaded or removed
            patterns = image_prune.valid_patterns(params.images_kept_by_prune)
        except ValueError as e:
            error_quit(str(e))

    py_files = _collect_py_files(paths)
    if not py_files:
        if prune:
            error_quit("no .py file found: the images of the labs are not known, none is removed")
        print("No .py files found.", file=sys.stderr)
        return

    unread = []     # the lab files that could not be read: their images are not known
    images = {params.default_docker_image}
    for f in py_files:
        images |= _extract_images_from_file(f, unread)

    print(f"Found {len(images)} image(s) across {len(py_files)} file(s):")
    for img in sorted(images):
        print(f"  {img}")
    kept = set(images)      # the images a prune leaves: these, and those of `--keep-labs`
    if prune:
        for f in _collect_py_files(_kept_lab_paths()):
            kept |= _extract_images_from_file(f, unread)
        if kept - images:
            print(f"Kept too, {len(kept - images)} image(s) of the lab files of --keep-labs:")
            for img in sorted(kept - images):
                print(f"  {img}")
    if dry_run:
        print("Dry run: nothing is downloaded and nothing is removed.", flush=True)
    # one pull per image and engine: each engine has a store of its own
    pulls = [] if removal_only else [(engine_name, image) for engine_name in engines for image in sorted(images)]
    # `--uid-ranges N`: then one more step per image, for the engines whose projects each have
    # a uid range and a copy of the image for it
    uid_ranges = 0 if removal_only else _uid_ranges()
    prepares = [(engine_name, image) for engine_name in engines for image in sorted(images)
                if get_engine(engine_name).prepares_uid_ranges] if uid_ranges else []
    steps = len(pulls) + len(prepares)
    if progress and not removal_only:
        emit_preload("start", total=steps)

    if random_delay and not dry_run:    # (the delay spreads the work of the hosts: a dry run has none)
        delay = random.uniform(0, random_delay)
        print(f"Waiting {delay:.1f}s (random delay up to {random_delay}s) …", flush=True)
        time.sleep(delay)

    errors = not_tried = 0  # the images whose pull failed, those that no space was left for
    failed = set()          # the (engine, image) the store did not get
    unreachable = {}        # the engines whose store did not answer, and why: asked once
    space = _Space(_min_free_space())

    def load(current: int, engine_name: str | None, image: str, later: list | None = None):
        """One image into the store of one engine.  *later*: the list that takes an image no
        space is left for, instead of the error, while a prune may still make room for it."""
        nonlocal errors, not_tried
        if progress:
            emit_preload("pull", image=image, current=current, total=steps)
        if from_other_stores and _already_there(image, engine_name):
            return
        lacking = space.lacking(engine_name)
        if lacking:
            if not from_other_stores and _already_there(image, engine_name, f" (the registry is not asked: {lacking})"):
                return
            where = f" ({engine_name})" if engine_name else ""
            if later is not None:
                print(f"  {image}{where}: not downloaded yet: {lacking}", flush=True)
                later.append((current, engine_name, image))
                return
            print(f"  ERROR {image}{where}: not downloaded: {lacking}", file=sys.stderr)
            not_tried += 1
            failed.add((engine_name, image))
            if progress:
                emit_preload("error", image=image, reason=PRELOAD_REASON_SPACE)
            return
        if from_other_stores and _copied_from_another_store(image, engine_name, unreachable):
            return
        if not (_pull_image(image) if engine_name is None else _pull_image(image, engine_name)):
            errors += 1
            failed.add((engine_name, image))
            if progress:
                emit_preload("error", image=image)

    # with a prune, an image no space is left for waits for it: the old versions may hold that space
    waiting = [] if prune and not unread else None
    for current, (engine_name, image) in enumerate(pulls, 1):
        load(current, engine_name, image, waiting)

    not_pruned = 0          # the stores that could not be listed
    if prune and unread:
        said = (f"no image is removed: {len(unread)} lab file(s) could not be read and may name images "
                f"({', '.join(unread[:3])}{', …' if len(unread) > 3 else ''})")
        print(f"ERROR {said}", file=sys.stderr)
        if progress:
            emit_preload("prune_error", text=said)
    elif prune:
        for engine_name in engines:
            if not _prune_store(engine_name, kept, patterns, progress, dry_run):
                not_pruned += 1
        for current, engine_name, image in waiting:
            load(current, engine_name, image)

    for current, (engine_name, image) in enumerate(prepares, len(pulls) + 1):
        if progress:
            emit_preload("prepare", image=image, current=current, total=steps)
        if (engine_name, image) in failed:
            continue
        lacking = space.lacking(engine_name)
        if lacking:     # (a copy per range, on a file system that does not share blocks)
            where = f" ({engine_name})" if engine_name else ""
            print(f"  warning: {image}{where}: its uid ranges are not prepared: {lacking}", file=sys.stderr)
            continue
        _prepare_uid_ranges(image, uid_ranges, engine_name)

    problems = (([f"{errors} image(s) failed to pull"] if errors else [])
                + ([f"{not_tried} image(s) not downloaded for lack of free space"] if not_tried else [])
                + (["no image removed, a lab file could not be read"] if prune and unread else [])
                + ([f"the images of {not_pruned} store(s) could not be listed"] if not_pruned else []))
    if problems:
        error_quit(", ".join(problems))
    elif not removal_only:
        print(f"All {len(images)} image(s) preloaded successfully.")
