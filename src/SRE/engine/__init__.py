"""The container engines of SRE: what deploys the machines of a project and acts on them.

``get_engine(name)`` gives the engine of that name, one object per name and process; ``base``
says what an engine provides.  Three engines: rootless Podman (``podman_engine``, the default
one), Kathara over Docker (``kathara_engine``), and Kathara over a Docker daemon that runs in a
virtual machine of the host (``kathara_kvm_engine``).

A project is run by one engine, chosen when it is created (``choice``) among those the host
allows (``params.host_allowed_engines()``, the default one first) and recorded in the project
(``origin``); every later command asks :func:`engine_of_project`.  Without a name,
``get_engine()`` gives the default engine of the host (``params.host_container_engine()``:
``params.container_engine_of_host()``, by default ``params.container_engine`` and, host by host,
``params.container_engine_by_host``; where they name none, ``params.default_container_engine()``:
Podman, or Kathara on a host that has Docker and was never prepared for Podman).
"""
import contextlib
import fcntl
import os
import tempfile
import threading

from .. import params
from . import docker_store
from .base import Engine, EngineError, EngineFull, SwitchModesUnsupported  # noqa: F401 (the names callers use)

_engines: dict = {}
_engines_lock = threading.Lock()


def _new_engine(name: str) -> Engine:
    """The engine *name*.  Its module is imported here, not with this package: a host needs the
    software of its own engines only."""
    if name == params.container_engine_podman:
        from .podman_engine import PodmanEngine
        return PodmanEngine()
    if name == params.container_engine_kathara_kvm:
        try:
            from .kathara_kvm_engine import KatharaKvmEngine
        except ImportError as e:    # the engine needs Kathara and the Docker SDK on the host, not Docker
            raise EngineError(f"the kathara-kvm engine is asked for on this host (container_engine and "
                              f"container_engines_allowed of params.py) and Kathara is not installed ({e}): "
                              f"{params.kathara_hint}") from None
        return KatharaKvmEngine()
    if name != params.container_engine_kathara:
        raise EngineError(f"{name!r} is not a container engine ({', '.join(params.container_engines)})")
    try:
        from .kathara_engine import KatharaEngine
    except ImportError as e:    # a host installed for the other engine: neither Kathara nor the Docker SDK
        raise EngineError(f"the Kathara engine is asked for on this host (container_engine and "
                          f"container_engines_allowed of params.py) and it is not installed ({e}): "
                          f"{params.kathara_missing_hint}") from None
    return KatharaEngine()


def get_engine(name: str | None = None) -> Engine:
    """The engine *name* of this process, created at the first call (evaluations run in
    threads); without a name, the default engine of this host."""
    if name is None:
        try:
            name = params.host_container_engine()
        except ValueError as e:
            raise EngineError(str(e)) from None
    engine = _engines.get(name)
    if engine is None:
        with _engines_lock:
            engine = _engines.get(name)
            if engine is None:
                engine = _engines[name] = _new_engine(name)
    return engine


def allowed_engine_names() -> tuple:
    """The names of the engines this host allows, its default first; an `EngineError` when the
    parameters do not say so properly."""
    try:
        return params.host_allowed_engines()
    except ValueError as e:
        raise EngineError(str(e)) from None


#: The engines the commands stay root for (``Engine.needs_root``).  Their one list is in
#: ``params`` (``container_engines_that_need_root``): what follows from it (root given up
#: before the code of a lab, the group the account works with) is asked at the entry of every
#: command, by the web agent and by the set-up scripts, on hosts that have the software of
#: their own engines only.
ENGINES_THAT_NEED_ROOT = frozenset(params.container_engines_that_need_root)


def host_needs_no_root() -> bool:
    """Whether none of the engines this host allows needs root: the host on which a command
    gives root up for good before the code of a lab runs (``params.root_only_at_entry``).
    Answered from ``params.py`` alone, which is root's: never from what a project records, a
    file the account of the engine writes.  False when the parameters name no engine properly
    (the command then ends on that, with the message of the parameter)."""
    return params.host_needs_no_root()


def missing_on_this_host(engine_name: str) -> str:
    """The path the engine *engine_name* needs on this host and that is not there, `''` when
    it is: whether the engine is set up here, not whether it runs.  Podman: its store
    (``params.podman_dir``, made by its set-up); kathara-kvm: the socket of its relay
    (``params.kvm_docker_socket``, socket-activated: there whether the virtual machine runs or
    not); Kathara: the socket of the Docker daemon (``params.docker_socket_path``)."""
    if engine_name == params.container_engine_podman:
        return '' if os.path.isdir(params.podman_dir) else params.podman_dir
    if engine_name == params.container_engine_kathara_kvm:
        return '' if os.path.exists(params.kvm_docker_socket) else params.kvm_docker_socket
    return '' if os.path.exists(params.docker_socket_path) else params.docker_socket_path


def engine_name_of_project(running_lab_name: str) -> str:
    """The name of the engine of the running project *running_lab_name*: the one its origin
    file records, else the default engine of this host (a project created before the engine
    was recorded, when a host had one engine)."""
    from ..origin import recorded_engine    # the two engine modules import nothing of SRE but params

    name = recorded_engine(params.origin_filename(running_lab_name))
    if name is None:
        try:
            name = params.host_container_engine()
        except ValueError as e:
            raise EngineError(str(e)) from None
    return name


def engine_of_project(running_lab_name: str) -> Engine:
    """The engine of the running project *running_lab_name* (:func:`engine_name_of_project`).
    The host need not allow it any more: a project is always evaluated and stopped by the
    engine that runs it."""
    return get_engine(engine_name_of_project(running_lab_name))


def engine_names_in_use() -> tuple:
    """The engines a host-wide command must go over: those the host allows, its default first,
    then those recorded by the projects still there (an engine the host allowed when they were
    started)."""
    from ..origin import recorded_engine

    names = list(allowed_engine_names())
    try:
        projects = sorted(os.listdir(params.sre_projects_dir))
    except OSError:
        projects = []
    for running_lab_name in projects:
        name = recorded_engine(params.origin_filename(running_lab_name))
        if name is not None and name not in names:
            names.append(name)
    return tuple(names)


#: Why a store is no source when it cannot be asked without starting something for it.
STORE_NOT_UP = "it does not run, or does not answer"
#: Why the store of an engine of ``params.images_never_copied_from`` is none.
STORE_NEVER_A_SOURCE = "images_never_copied_from of params.py names it"


def source_engine(name: str):
    """The engine *name* as the source of an image (:func:`image_sources`, :func:`copy_image`).
    The engine itself, but for the Docker store of a host where the commands give root up
    before the code of a lab: nothing that runs as the account reaches the Docker daemon
    there, and the store is read through the reader the command started at its entry
    (``docker_store``), which has what a copy asks its source."""
    if name == params.container_engine_kathara:
        reader = docker_store.reader()
        if reader is not None:
            return reader
    return get_engine(name)


def image_sources(image: str, but: str | None = None, unreachable: dict | None = None,
                  up_only: bool = False) -> list:
    """The names of the engines, other than *but* (the default engine of the host without a
    name), whose store on this host holds *image*: those the host allows first, in its order,
    then the other engines SRE knows.  **Allowed or not**: a store is only read here, nothing
    is run with its engine, and a host that changed its engine keeps the images of the one of
    before.  An engine that is not installed, or whose store does not answer, holds nothing;
    its name is added to *unreachable* with the reason (a dictionary the caller keeps, so that
    it is asked once), and so is an engine the site never copies from
    (``params.images_never_copied_from``), which is asked nothing at all.  *up_only*: a store
    that asking would start (``Engine.store_is_up()``: the virtual machine of an engine, when
    it is stopped) is not asked, and so is no source."""
    try:
        target = but if but is not None else params.host_container_engine()
        allowed = list(params.host_allowed_engines())
        never = params.engines_never_copied_from()
    except ValueError as e:
        raise EngineError(str(e)) from None
    sources = []
    for name in allowed + [name for name in params.container_engines if name not in allowed]:
        if name == target or (unreachable is not None and name in unreachable):
            continue
        try:
            if name in never:
                raise EngineError(STORE_NEVER_A_SOURCE)
            engine = source_engine(name)
            if up_only and not engine.store_is_up():
                raise EngineError(STORE_NOT_UP)
            if engine.has_image(image):
                sources.append(name)
        except EngineError as e:
            if unreachable is not None:
                unreachable[name] = str(e)
    return sources


def copy_image(image: str, source, target: Engine) -> tuple:
    """Copy *image* from the store of *source* (an engine, or what :func:`source_engine` gives
    for one) into the store of *target*, on this host: the
    archive one engine writes is read by the other as it comes, nothing goes to the disk.
    ``(whether it succeeded, what the failing side said)``; nothing is raised."""
    with tempfile.TemporaryFile() as errors:
        try:
            writing = source.open_image_archive(image, errors)
        except (EngineError, OSError) as e:
            return False, str(e)
        try:
            loaded, said = target.load_image_archive(writing.stdout)
        except (EngineError, OSError) as e:
            loaded, said = False, str(e)
        finally:
            writing.stdout.close()      # a load that stopped early: the writer ends on its closed pipe
            status = writing.wait()
        if not loaded:
            return False, said
        if status != 0:
            errors.seek(0)
            return False, errors.read().decode(errors='replace').strip() or f"exit status {status}"
        return True, said


def images_of_save(archive_path: str) -> dict:
    """``{machine name: image}`` for the machines a save file holds with what each changed in
    its image: the image it was saved from, which a restore gives it again.  Nothing for a
    file that holds whole images or that cannot be read (the engine that restores it says what
    is wrong with it)."""
    from . import save_format

    try:
        mode, saved = save_format.read_archive(archive_path)
    except EngineError:
        return {}
    if mode != save_format.MODE_DIFF:
        return {}
    return {name: machine.image for name, machine in saved.items()}


@contextlib.contextmanager
def _one_copy_at_a_time():
    """The copies of images between the stores of this host, one at a time whatever the process
    (several projects started together that lack the same image: one copy, the others find the
    image there): a lock on ``params.sre_pub_dir`` itself, a directory every `sre` command can
    open (no lock file to own).  Without that directory the copy is made all the same."""
    try:
        lock = os.open(params.sre_pub_dir, os.O_RDONLY)
    except OSError:
        lock = None
    try:
        if lock is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield
    finally:
        if lock is not None:
            os.close(lock)


def take_from_other_stores(images, target_name: str | None = None, before_first_copy=None,
                           before_search=None, unreachable: dict | None = None) -> list:
    """Before the machines of a project are made by the engine *target_name* (the default
    engine of the host without a name): each of *images* its store lacks is copied from the
    store of another engine of this host that has it and that can be asked now
    (:func:`image_sources` with ``up_only``), the first whose copy works.  An image no store
    has, or whose copies all failed, is left to the engine, which downloads what it lacks when
    it deploys.

    One question to the store of the engine per image when it has them all, and nothing else.
    *before_search* is called with each image the store lacks, before the other stores are
    asked for it; *before_first_copy* once, before the first copy (or the wait for another
    command's).  *unreachable*: the dictionary of :func:`image_sources`, for a caller that says
    which stores were not asked.  Returns what was tried, in order: ``(image, source, '')`` for a copy that
    gave the image, ``(image, source, what failed)`` for one that did not.  Raises nothing: an
    engine that cannot be loaded or asked is no source, and the project is started all the same."""
    tried = []
    unreachable = {} if unreachable is None else unreachable    # the stores that did not answer: asked once
    told = False
    try:
        target = get_engine(target_name)
    except EngineError:
        return tried
    for image in dict.fromkeys(images):
        try:
            if target.has_image(image):
                continue
            if before_search is not None:
                before_search(image)
            sources = image_sources(image, target_name, unreachable, up_only=True)
            if not sources:
                continue
            if not told and before_first_copy is not None:
                before_first_copy()
            told = True
            with _one_copy_at_a_time():
                if target.has_image(image):
                    continue    # another command copied or downloaded it while this one waited
                for name in sources:
                    copied, said = copy_image(image, source_engine(name), target)
                    if copied and not target.has_image(image):
                        copied, said = False, "the store does not hold the image after the copy"
                    tried.append((image, name, '' if copied else (said or "the copy failed")))
                    if copied:
                        break
        except (EngineError, OSError) as e:
            tried.append((image, None, str(e)))
    return tried
