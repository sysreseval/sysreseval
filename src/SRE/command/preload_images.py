import ast
import os
import random
import sys
import time
import warnings
from pathlib import Path

from .. import params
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


def _extract_images_from_file(path: Path) -> set[str]:
    """The docker images named by a lab source file.  The file is parsed, never imported; one that
    does not parse names nothing (it could not be started either) and is reported on stderr."""
    try:
        source = path.read_text(errors='replace')
    except OSError as e:
        print(f"warning: cannot read '{path}': {e}", file=sys.stderr)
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


def action_preload_images():
    """``--progress``: the steps are also written as JSON lines on stderr (``progress.emit_preload``)
    for the web agent, which runs the preload of its host when the portal lets it; the output
    on stdout and the exit status are the same with or without it.

    ``--min-free-space``: an image is neither downloaded nor copied into a store whose file
    system has less than that free (a disk filled by a preload stops the projects that run).  One
    that is missing then is an error of the command; one the store has is left as it is."""
    user_not_allowed()

    random_delay = SRE.args.random_delay
    paths = SRE.args.paths
    progress = SRE.args.progress
    # the registry is only asked for the images no store of this host has
    from_other_stores = getattr(SRE.args, 'from_other_stores', False) is True
    engines = _engines_to_preload()

    py_files = _collect_py_files(paths)
    if not py_files:
        print("No .py files found.", file=sys.stderr)
        return

    images = {params.default_docker_image}
    for f in py_files:
        images |= _extract_images_from_file(f)

    print(f"Found {len(images)} image(s) across {len(py_files)} file(s):")
    for img in sorted(images):
        print(f"  {img}")
    # one pull per image and engine: each engine has a store of its own
    pulls = [(engine_name, image) for engine_name in engines for image in sorted(images)]
    # `--uid-ranges N`: then one more step per image, for the engines whose projects each have
    # a uid range and a copy of the image for it
    uid_ranges = _uid_ranges()
    prepares = [(engine_name, image) for engine_name in engines for image in sorted(images)
                if get_engine(engine_name).prepares_uid_ranges] if uid_ranges else []
    steps = len(pulls) + len(prepares)
    if progress:
        emit_preload("start", total=steps)

    if random_delay:
        delay = random.uniform(0, random_delay)
        print(f"Waiting {delay:.1f}s (random delay up to {random_delay}s) …", flush=True)
        time.sleep(delay)

    errors = not_tried = 0  # the images whose pull failed, those that no space was left for
    failed = set()          # the (engine, image) the store did not get
    unreachable = {}        # the engines whose store did not answer, and why: asked once
    space = _Space(_min_free_space())
    for current, (engine_name, image) in enumerate(pulls, 1):
        if progress:
            emit_preload("pull", image=image, current=current, total=steps)
        if from_other_stores and _already_there(image, engine_name):
            continue
        lacking = space.lacking(engine_name)
        if lacking:
            if not from_other_stores and _already_there(image, engine_name, f" (the registry is not asked: {lacking})"):
                continue
            where = f" ({engine_name})" if engine_name else ""
            print(f"  ERROR {image}{where}: not downloaded: {lacking}", file=sys.stderr)
            not_tried += 1
            failed.add((engine_name, image))
            if progress:
                emit_preload("error", image=image, reason=PRELOAD_REASON_SPACE)
            continue
        if from_other_stores and _copied_from_another_store(image, engine_name, unreachable):
            continue
        if not (_pull_image(image) if engine_name is None else _pull_image(image, engine_name)):
            errors += 1
            failed.add((engine_name, image))
            if progress:
                emit_preload("error", image=image)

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

    if errors or not_tried:
        error_quit(", ".join(([f"{errors} image(s) failed to pull"] if errors else [])
                             + ([f"{not_tried} image(s) not downloaded for lack of free space"] if not_tried else [])))
    else:
        print(f"All {len(images)} image(s) preloaded successfully.")
