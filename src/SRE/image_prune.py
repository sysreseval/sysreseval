"""Which images of a store the prune of ``sre preload-images`` removes.

Nothing is asked of a store here: the images it holds are given (``Engine.stored_images``), with
the names the lab files give their images and the name patterns a site never wants removed
(``images_kept_by_prune`` of ``params.py``).

**Names.**  A lab names an image as Docker does (``debian:13``, ``sysreseval/base13:1.55``), and
each store spells what it holds its own way (Docker the same, Podman with the registry:
``docker.io/library/debian:13``).  Two names are compared in their full form,
:func:`canonical_name`.
"""
from fnmatch import fnmatchcase
from typing import NamedTuple

DEFAULT_REGISTRY = 'docker.io'
DEFAULT_NAMESPACE = 'library'       # of the default registry: `debian` is `library/debian` there
DEFAULT_TAG = 'latest'
#: The other names of the default registry.
_DEFAULT_REGISTRY_ALIASES = ('index.docker.io', 'registry-1.docker.io', 'registry.hub.docker.com')
_ID_PREFIX = 'sha256:'
_SHORT_ID = 12


def canonical_name(name: str) -> str:
    """*name* in full: ``registry/path:tag``, or ``registry/path@digest`` for a name with a
    digest (its tag, if it has one too, says nothing more).  The first part of a name is a
    registry when it has a dot or a port, or is ``localhost``: the rule of Docker."""
    name = name.strip()
    if not name:
        return name
    rest, at, digest = name.partition('@')
    first, slash, remainder = rest.partition('/')
    if slash and ('.' in first or ':' in first or first == 'localhost'):
        registry, path = first.lower(), remainder
    else:
        registry, path = DEFAULT_REGISTRY, rest
    if registry in _DEFAULT_REGISTRY_ALIASES:
        registry = DEFAULT_REGISTRY
    tag = ''
    if ':' in path.rsplit('/', 1)[-1]:
        path, _, tag = path.rpartition(':')
    if registry == DEFAULT_REGISTRY and '/' not in path:
        path = f'{DEFAULT_NAMESPACE}/{path}'
    if at:
        return f'{registry}/{path}@{digest}'
    return f'{registry}/{path}:{tag or DEFAULT_TAG}'


def _familiar(full: str) -> list:
    """A canonical name as Docker shows it, without the default registry (``library/debian:12``)
    and without its namespace either (``debian:12``); the name itself for another registry."""
    forms = [full]
    for prefix in (f'{DEFAULT_REGISTRY}/', f'{DEFAULT_NAMESPACE}/'):
        if not forms[-1].startswith(prefix):
            break
        forms.append(forms[-1][len(prefix):])
    return forms


def _without_version(name: str) -> str:
    """*name* without its tag or digest."""
    rest = name.partition('@')[0]
    return rest.rpartition(':')[0] if ':' in rest.rsplit('/', 1)[-1] else rest


def _spellings(name: str) -> set:
    """Every way a pattern may name the image *name*: as the store spells it, in full, as Docker
    shows it, each with and without its tag."""
    forms = {name, *_familiar(canonical_name(name))}
    return forms | {_without_version(form) for form in forms}


def valid_patterns(value) -> tuple:
    """*value* (``images_kept_by_prune`` of ``params.py``) as a tuple of patterns; a ValueError
    that names the parameter for anything that is not a list or tuple of non-empty strings."""
    if not isinstance(value, (list, tuple)) or not all(isinstance(item, str) and item.strip() for item in value):
        raise ValueError("images_kept_by_prune of params.py must be a list of image name patterns "
                         f"(\"registry.example.org/*\", \"prom/node-exporter\"), not {value!r}")
    return tuple(item.strip() for item in value)


def kept_by(patterns, names) -> str | None:
    """The first of *patterns* that matches one of *names*, None when none does.  A pattern is
    one of the shell (``*``, ``?``, ``[...]``; the case counts), compared with each name as the
    store spells it, in full and as Docker shows it, with and without its tag."""
    spellings = set().union(*(_spellings(name) for name in names)) if names else set()
    for pattern in patterns:
        if any(fnmatchcase(spelling, pattern) for spelling in spellings):
            return pattern
    return None


def short_id(image_id: str) -> str:
    """The first characters of the id of an image, as the engines show it."""
    return (image_id[len(_ID_PREFIX):] if image_id.startswith(_ID_PREFIX) else image_id)[:_SHORT_ID]


def references(image) -> list:
    """Every way the store names *image*: its names, then its names by digest."""
    return list(image.names) + list(getattr(image, 'digests', ()))


def _repository(name: str) -> str:
    """The repository of *name*, in full: the name without its tag or digest."""
    return _without_version(canonical_name(name))


def references_to_remove(image) -> list:
    """What is removed from a store, in this order, for *image* to leave it: each of its names
    (a store removes an image with its last name), and its id when it has no name, or when a
    digest also names it in a repository none of its names is in (it would stay under it)."""
    repositories = {_repository(name) for name in image.names}
    elsewhere = any(_repository(digest) not in repositories for digest in getattr(image, 'digests', ()))
    return list(image.names) + ([image.id] if not image.names or elsewhere else [])


def label(image) -> str:
    """What an image is called in the output: its first name, its short id when it has none."""
    named = references(image)
    return named[0] if named else f"image {short_id(image.id)} (no name)"


class Selection(NamedTuple):
    """The images of a store, sorted by what the prune does with them."""
    to_remove: list         # those of no lab, that nothing uses and no pattern keeps
    in_use: list            # those of no lab that a container was made from
    by_pattern: list        # (image, pattern): those of no lab that a pattern keeps
    named: list             # those a lab names


def select(stored, kept_names, patterns=()) -> Selection:
    """Sort the images *stored* in a store (``Engine.stored_images``: objects with ``id``,
    ``names``, ``digests``, ``in_use``).

    An image is one of a lab when **one** of its names (by tag or by digest) is among
    *kept_names*: it is then left whole, with its other names.  An image without any name is of
    no lab."""
    kept = {canonical_name(name) for name in kept_names}
    selection = Selection([], [], [], [])
    for image in stored:
        named = references(image)
        if any(canonical_name(name) in kept for name in named):
            selection.named.append(image)
        elif image.in_use:
            selection.in_use.append(image)
        elif (pattern := kept_by(patterns, named)) is not None:
            selection.by_pattern.append((image, pattern))
        else:
            selection.to_remove.append(image)
    return selection
