"""The preload of the Docker images of the labs on this host, when the portal gives it its turn.

``sre preload-images`` pulls every image the lab files name; run at boot by every workstation
at once (the unit ``sre-preload-images.service``), these downloads take the whole bandwidth of a
site.  The agent runs it instead, and the portal lets a few hosts preload at a time (``[pool]
max_preloads`` of web.toml).  The agents do not know the portal's address, so a host *asks*
through its status and the portal *grants* with a request:

* ``idle``: nothing asked;
* ``pending``: a preload is wanted — the agent started with ``[preload] at_start``, or
  ``POST /v1/preload/request`` (``sre-web-tool preload``) —, shown in ``GET /v1/status``;
* ``running``: ``POST /v1/preload/start`` came (the turn of this host): a privileged
  ``sre preload-images --progress <paths>`` runs, its progress read on stderr;
* ``done`` / ``failed``: its end; ``failed`` says which images could not be pulled.  Neither is
  tried again by itself: the next request (or start of the agent) asks again.

Which engines of the host get the images is said by ``params.py`` (``agent_preload_engines`` and
``agent_preload_engines_by_host``): every engine the host allows unless they name some.  One that
is not set up on the host is left out, and the log says so.

Nothing is kept across a restart of the agent, and without a portal a host stays ``pending``:
the images a project needs are then pulled by its ``sre start``, as without any preload.

**The old images.**  Each new version of the images is downloaded and the versions of before
stay in the stores.  ``sre preload-images`` removes the images no lab file names and no
container was made from (but those ``images_kept_by_prune`` of ``params.py`` keeps), two ways:

* ``[preload] prune = true``: every preload of this agent ends with it (``--prune``);
* ``POST /v1/preload/prune`` (``sre-web-tool prune-images``, the Pool page): the :class:`Pruner`
  runs ``sre preload-images --prune-only`` at once, outside the turns of the portal: nothing
  is downloaded.  Its states are ``idle`` → ``running`` → ``done`` | ``failed``.

Either way the lab directories of the installation are all read (given as the paths, or as
``--keep-labs`` beside ``[preload] paths``): an image a lab of the host names is never removed
because the site preloads a part of its labs only.
"""
import asyncio
import logging
import time

from SRE import params
from SRE.sizes import size_text

from .runner import (SreRunner, StreamingRun, CommandTimeout, sre_args, last_message, PHASE_PRELOAD, PRELOAD_IDLE,
                     PRELOAD_PENDING, PRELOAD_RUNNING, PRELOAD_DONE, PRELOAD_FAILED, PRUNE_IDLE, PRUNE_RUNNING,
                     PRUNE_DONE, PRUNE_FAILED)
from ..config import PreloadConfig

log = logging.getLogger('sreweb.agent')

PRELOAD_COMMAND = 'preload-images'
PROGRESS_OPTION = '--progress'
#: ``[preload] from_other_stores``: an image is copied from another store of the host first.
FROM_OTHER_STORES_OPTION = '--from-other-stores'
#: ``[preload] uid_ranges``: each image is also made ready for that many uid ranges (Podman).
UID_RANGES_OPTION = '--uid-ranges'
#: ``[preload] min_free_space``: no image is loaded below that much free space.
MIN_FREE_SPACE_OPTION = '--min-free-space'
#: ``[preload] prune``: the images no lab uses are removed once the others are there.
PRUNE_OPTION = '--prune'
#: The removal alone (``POST /v1/preload/prune``).
PRUNE_ONLY_OPTION = '--prune-only'
#: The lab directories whose images a prune keeps without downloading them, once per directory.
KEEP_LABS_OPTION = '--keep-labs'
#: ``agent_preload_engines`` of ``params.py``: the stores filled, the option given once per engine.
ENGINE_OPTION = '--engine'
PRELOAD_USER = 'root'           # the LOGNAME of the privileged call: no user is behind a preload
#: The ``status`` of the ``preload`` events of ``sre preload-images --progress`` (``SRE/progress.py``).
EVENT_START = 'start'
EVENT_PULL = 'pull'
EVENT_PREPARE = 'prepare'       # an image made ready for the uid ranges: a step like a pull
EVENT_ERROR = 'error'
REASON_SPACE = 'space'          # the ``reason`` of an error: the image was not tried, for lack of free space
EVENT_PRUNE = 'prune'           # an image no lab uses is being removed (``image``)
EVENT_PRUNED = 'pruned'         # the store of an engine is done: ``removed``, ``in_use``, ``kept``, ``not_removed``, ``freed``
EVENT_PRUNE_ERROR = 'prune_error'   # nothing was removed from a store, or from any (``text``)
STOP_GRACE = 5.0                # seconds a stopped preload gets to end before it is killed
MAX_NAMED_IMAGES = 5            # the failed images named in the error (the others are counted)
MAX_ERROR_TEXT = 500            # the characters kept of what `sre` says of a prune that removed nothing


def _count(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _named(images: list) -> str:
    more = len(images) - MAX_NAMED_IMAGES
    return ', '.join(images[:MAX_NAMED_IMAGES]) + (f' and {more} more' if more > 0 else '')


def _under(path: str, directory: str) -> bool:
    """Whether *path* is *directory* or below it (by their names alone)."""
    return path == directory or path.startswith(directory.rstrip('/') + '/')


class Preloader:
    def __init__(self, runner: SreRunner, cfg: PreloadConfig, *, default_paths=(), missing=None):
        """*default_paths*: the lab directories of the installation, scanned when ``[preload]
        paths`` names none.  *missing*: what the engine of a name needs and the host does not
        have, `''` when it is set up (``SRE.engine.missing_on_this_host``); without it every
        engine is taken for set up."""
        self.runner = runner
        self.cfg = cfg
        self.missing = missing or (lambda engine: '')
        self.paths = list(cfg.paths) or list(default_paths)
        # the lab directories of the installation that the paths above do not cover: their
        # images are not downloaded, and a prune keeps them all the same
        self.kept_paths = [directory for directory in default_paths
                           if not any(_under(directory, path) for path in self.paths)]
        self.removed = 0                # the images the prune of the last preload removed
        self.state = PRELOAD_PENDING if cfg.at_start else PRELOAD_IDLE
        self._since = time.monotonic()
        self.total = 0                  # the images of the run, and the one being pulled
        self.current = 0
        self.image = ''
        self.error = ''
        self.failed_images: list = []
        self.not_loaded: list = []      # the images that no space was left for
        self._task: asyncio.Task | None = None
        self._run: StreamingRun | None = None
        self._interrupted = False

    # -- state ----------------------------------------------------------------------------------

    @property
    def running(self) -> bool:
        return self.state == PRELOAD_RUNNING

    def _set(self, state: str):
        self.state = state
        self._since = time.monotonic()

    def _reset(self):
        self.total = self.current = self.removed = 0
        self.image = self.error = ''
        self.failed_images = []
        self.not_loaded = []
        self.not_pruned = ''            # why the prune of the preload removed nothing

    def to_dict(self) -> dict:
        """The ``preload`` object of ``GET /v1/status``; ``since``: seconds in the state (the
        portal serves the host that has waited longest first); with ``[preload] prune``,
        ``removed``: the old images the preload removed at its end."""
        return {'state': self.state, 'since': round(time.monotonic() - self._since), 'total': self.total,
                'current': self.current, 'image': self.image, 'error': self.error,
                **({'removed': self.removed} if self.cfg.prune else {})}

    # -- requests -------------------------------------------------------------------------------

    def request(self):
        """A preload is wanted: the host waits for its turn.  A host already waiting keeps its
        place, a running preload goes on."""
        if self.state in (PRELOAD_PENDING, PRELOAD_RUNNING):
            return
        self._reset()
        self._set(PRELOAD_PENDING)
        log.info("preload of the images asked: waiting for the portal")

    def start(self) -> bool:
        """The turn of this host: the pending preload starts.  True when a preload runs (this
        one, or one already running), False when none was asked."""
        if self.state == PRELOAD_RUNNING:
            return True
        if self.state != PRELOAD_PENDING:
            return False
        self._reset()
        self._interrupted = False
        self._set(PRELOAD_RUNNING)
        self._task = asyncio.ensure_future(self._execute())
        return True

    async def stop(self):
        """Stop the preload in progress (the agent stops or restarts: neither waits for hours of
        downloads; Docker keeps the layers already there): it is wanted again, ``pending``."""
        task = self._task
        if task is None or task.done():
            return
        self._interrupted = True
        if self._run is not None:
            await self._run.cancel(grace=STOP_GRACE)
        await asyncio.gather(task, return_exceptions=True)

    # -- the run --------------------------------------------------------------------------------

    async def _execute(self):
        started = time.monotonic()
        try:
            state, error = await self._pull()
        except Exception:
            log.exception("preload of the images failed")
            state, error = PRELOAD_FAILED, "internal error"
        finally:
            self._run = None
        elapsed = time.monotonic() - started
        if state == PRELOAD_PENDING:
            self._reset()
            log.info("preload of the images stopped after %.0f s: asked again", elapsed)
        elif state == PRELOAD_DONE:
            self.image = ''
            log.info("preload of the images done: %d image(s) in %.0f s%s", self.total, elapsed,
                     f", {self.removed} old image(s) removed" if self.cfg.prune else '')
        else:
            self.image, self.error = '', error
            log.warning("preload of the images failed after %.0f s: %s", elapsed, error)
        self._set(state)

    def _engines(self) -> tuple | None:
        """The engines named to ``sre``, None for those it takes by itself (every engine the host
        allows): what ``params.py`` says, less the engines that are not set up on this host, whose
        images would all fail.  ValueError when a parameter is wrong, or when none is set up."""
        engines = params.host_preload_engines()
        wanted = engines or params.host_allowed_engines()
        absent = {engine: path for engine in wanted if (path := self.missing(engine))}
        if not absent:
            return engines
        said = ', '.join(f"{engine} ({path} is missing)" for engine, path in absent.items())
        if len(absent) == len(wanted):
            raise ValueError(f"no engine to preload is set up on this host: {said}")
        log.warning("preload of the images: engine(s) left out, not set up on this host: %s", said)
        return tuple(engine for engine in wanted if engine not in absent)

    async def _pull(self) -> tuple:
        """Run ``sre preload-images``; the state it ends in and the error text."""
        if not self.paths:
            return PRELOAD_FAILED, "no lab directory to scan"
        try:
            engines = self._engines()
        except ValueError as e:
            return PRELOAD_FAILED, str(e)
        log.info("preload of the images of %s%s", ', '.join(self.paths),
                 f" for {', '.join(engines)}" if engines else '')
        try:
            options = [PROGRESS_OPTION] + ([FROM_OTHER_STORES_OPTION] if self.cfg.from_other_stores else [])
            if self.cfg.uid_ranges > 0:
                options.append(f'{UID_RANGES_OPTION}={self.cfg.uid_ranges}')
            if self.cfg.min_free_space > 0:
                options.append(f'{MIN_FREE_SPACE_OPTION}={self.cfg.min_free_space}')
            if self.cfg.prune:
                options.append(PRUNE_OPTION)
                options += [f'{KEEP_LABS_OPTION}={directory}' for directory in self.kept_paths]
            options += [f'{ENGINE_OPTION}={engine}' for engine in engines or ()]
            run = await self.runner.stream(PRELOAD_USER, sre_args(PRELOAD_COMMAND, *self.paths, options=options),
                                           privileged=True, timeout=self.cfg.timeout)
        except OSError as e:
            return PRELOAD_FAILED, f"cannot run sre: {e}"
        self._run = run
        if self._interrupted:           # stopped while sre was being spawned
            await run.cancel(grace=STOP_GRACE)
        try:
            async for event in run.events():        # always consumed: the runner counts the command until then
                self._event(event)
        except CommandTimeout as e:
            return PRELOAD_FAILED, e.message
        if self._interrupted:
            return PRELOAD_PENDING, ''
        if run.rc == 0:
            return PRELOAD_DONE, ''
        failures = []
        if self.not_loaded:
            failures.append(f"{len(self.not_loaded)} of {self.total} image(s) not downloaded, less than "
                            f"{size_text(self.cfg.min_free_space)} free on this host: {_named(self.not_loaded)}")
        if self.failed_images:
            failures.append(f"{len(self.failed_images)} of {self.total} image(s) failed to pull: "
                            f"{_named(self.failed_images)}")
        if self.not_pruned:
            failures.append(self.not_pruned)
        if failures:
            return PRELOAD_FAILED, '; '.join(failures)
        return PRELOAD_FAILED, last_message(run.stderr) or f"sre exited with status {run.rc}"

    def _event(self, event: dict):
        if event.get('phase') != PHASE_PRELOAD:
            return
        status = event.get('status')
        if status == EVENT_START:
            self.total = _count(event.get('total'))
        elif status in (EVENT_PULL, EVENT_PREPARE):
            self.image = str(event.get('image', ''))
            self.current = _count(event.get('current'))
            self.total = _count(event.get('total')) or self.total
        elif status == EVENT_ERROR:
            failed = self.not_loaded if event.get('reason') == REASON_SPACE else self.failed_images
            failed.append(str(event.get('image', '')))
        elif status == EVENT_PRUNE:
            self.image = str(event.get('image', ''))
        elif status == EVENT_PRUNED:
            self.removed += _count(event.get('removed'))
        elif status == EVENT_PRUNE_ERROR:
            self.not_pruned = str(event.get('text', ''))[:MAX_ERROR_TEXT] or "the old images were not removed"


class Pruner:
    """The removal of the images no lab uses, asked by the portal (``POST /v1/preload/prune``):
    one privileged ``sre preload-images --progress --prune-only`` on the lab directories the
    preloads scan and those of the installation, for the engines the preloads fill.  Nothing
    is downloaded, so it waits for no turn; nothing is kept across a restart of the agent."""

    def __init__(self, runner: SreRunner, preloader: Preloader):
        self.runner = runner
        self.preloader = preloader      # its paths, its engines, the timeout of [preload]
        self.state = PRUNE_IDLE
        self._since = time.monotonic()
        self.image = ''                 # the image being removed
        self.removed = self.in_use = self.kept = self.not_removed = self.freed = 0
        self.error = ''
        self._task: asyncio.Task | None = None
        self._run: StreamingRun | None = None
        self._interrupted = False

    @property
    def running(self) -> bool:
        return self.state == PRUNE_RUNNING

    @property
    def paths(self) -> list:
        """Every lab directory whose images are kept: what the preloads scan, then the lab
        directories of the installation they leave out."""
        return list(self.preloader.paths) + list(self.preloader.kept_paths)

    def _set(self, state: str):
        self.state = state
        self._since = time.monotonic()

    def to_dict(self) -> dict:
        """The ``prune`` object of ``GET /v1/status``: the state and the seconds in it, the
        image being removed, and what the run did so far (of the last run, once it is over):
        the images removed, those kept because a container was made from them (``in_use``) or
        by ``images_kept_by_prune`` (``kept``), those the engine refused to remove, the bytes
        the stores gave back."""
        return {'state': self.state, 'since': round(time.monotonic() - self._since), 'image': self.image,
                'removed': self.removed, 'in_use': self.in_use, 'kept': self.kept, 'not_removed': self.not_removed,
                'freed': self.freed, 'error': self.error}

    def start(self):
        """Remove the old images now; a removal already running goes on."""
        if self.state == PRUNE_RUNNING:
            return
        self.image = self.error = ''
        self.removed = self.in_use = self.kept = self.not_removed = self.freed = 0
        self._interrupted = False
        self._set(PRUNE_RUNNING)
        self._task = asyncio.ensure_future(self._execute())

    async def stop(self):
        """Stop the removal in progress (the agent stops or restarts): the images already
        removed are gone, the others stay; nothing is asked again."""
        task = self._task
        if task is None or task.done():
            return
        self._interrupted = True
        if self._run is not None:
            await self._run.cancel(grace=STOP_GRACE)
        await asyncio.gather(task, return_exceptions=True)

    async def _execute(self):
        started = time.monotonic()
        try:
            state, error = await self._remove()
        except Exception:
            log.exception("removal of the old images failed")
            state, error = PRUNE_FAILED, "internal error"
        finally:
            self._run = None
        elapsed = time.monotonic() - started
        self.image, self.error = '', error
        if state == PRUNE_DONE:
            log.info("old images removed: %d image(s), %s freed, in %.0f s (%d in use, %d kept by "
                     "images_kept_by_prune, %d not removed)", self.removed, size_text(self.freed), elapsed,
                     self.in_use, self.kept, self.not_removed)
        elif state == PRUNE_IDLE:
            log.info("removal of the old images stopped after %.0f s: %d image(s) removed", elapsed, self.removed)
        else:
            log.warning("removal of the old images failed after %.0f s: %s", elapsed, error)
        self._set(state)

    async def _remove(self) -> tuple:
        """Run ``sre preload-images --prune-only``; the state it ends in and the error text."""
        paths = self.paths
        if not paths:
            return PRUNE_FAILED, "no lab directory to scan"
        try:
            engines = self.preloader._engines()
        except ValueError as e:
            return PRUNE_FAILED, str(e)
        log.info("removal of the images no lab of %s uses%s", ', '.join(paths),
                 f" for {', '.join(engines)}" if engines else '')
        options = [PROGRESS_OPTION, PRUNE_ONLY_OPTION] + [f'{ENGINE_OPTION}={engine}' for engine in engines or ()]
        try:
            run = await self.runner.stream(PRELOAD_USER, sre_args(PRELOAD_COMMAND, *paths, options=options),
                                           privileged=True, timeout=self.preloader.cfg.timeout)
        except OSError as e:
            return PRUNE_FAILED, f"cannot run sre: {e}"
        self._run = run
        if self._interrupted:           # stopped while sre was being spawned
            await run.cancel(grace=STOP_GRACE)
        errors = []
        try:
            async for event in run.events():        # always consumed: the runner counts the command until then
                self._event(event, errors)
        except CommandTimeout as e:
            return PRUNE_FAILED, e.message
        if self._interrupted:
            return PRUNE_IDLE, ''
        if run.rc == 0:
            return PRUNE_DONE, ''
        return PRUNE_FAILED, '; '.join(errors) or last_message(run.stderr) or f"sre exited with status {run.rc}"

    def _event(self, event: dict, errors: list):
        if event.get('phase') != PHASE_PRELOAD:
            return
        status = event.get('status')
        if status == EVENT_PRUNE:
            self.image = str(event.get('image', ''))
        elif status == EVENT_PRUNED:        # one per engine: the figures of the run are their sums
            self.image = ''
            self.removed += _count(event.get('removed'))
            self.in_use += _count(event.get('in_use'))
            self.kept += _count(event.get('kept'))
            self.not_removed += _count(event.get('not_removed'))
            self.freed += _count(event.get('freed'))
        elif status == EVENT_PRUNE_ERROR:
            errors.append(str(event.get('text', ''))[:MAX_ERROR_TEXT])
