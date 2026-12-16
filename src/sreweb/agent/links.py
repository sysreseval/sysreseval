"""The state of the links of a project, followed while a page shows its Networks tab.

One ``sre links --follow --json`` per project, privileged (it tells every machine) and shared by the
pages of the project: it starts with the first page that says its Networks tab is on the screen and
ends ``GRACE`` seconds after the last one left it, with the project, or with the agent.  What it
prints goes to every page that shows the column, as one ``links`` event, **cut for each** to what
its user may be told (``access.visible_links``): a page is never sent the rest.
"""
import asyncio
import contextlib
import json
import logging

from SRE import params

from . import access
from .runner import cancel_process, sre_args

log = logging.getLogger(__name__)

EVENT_LINKS = 'links'       # {'states': {machine: {interface: state} | None}}, None: no longer followed
LINKS_FRAME = 'links'       # what a page sends: {'t': 'links', 'on': true | false}
LINKS_FRAME_MAX = 256
GRACE = 10.0
RETRY = 10.0                # a command that ended by itself is run again, later each time
RETRY_MAX = 300.0
STOP_TIMEOUT = 5.0          # a command whose standard input was closed has this long to end


def links_frame(text: str) -> bool | None:
    """Whether a page says its Networks tab is on the screen; ``None`` for any other frame."""
    if len(text) > LINKS_FRAME_MAX:
        return None
    try:
        obj = json.loads(text)
    except ValueError:
        return None
    if not isinstance(obj, dict) or obj.get('t') != LINKS_FRAME or not isinstance(obj.get('on'), bool):
        return None
    return obj['on']


class _Watch:
    """The command of one project and the pages it runs for."""

    def __init__(self, project):
        self.project = project
        self.pages = set()          # id() of the subscribers whose tab is on the screen
        self.states = None
        self.task: asyncio.Task | None = None
        self.grace: asyncio.TimerHandle | None = None


class LinkWatcher:
    def __init__(self, registry, runner):
        self.registry = registry
        self.runner = runner
        self._watches: dict[str, _Watch] = {}
        self._ending: set[asyncio.Task] = set()
        self._stopped = False
        registry.on_removed.append(self.stop)

    async def set(self, project, sub, on: bool):
        """The page of *sub* shows its Networks tab, or no longer does."""
        if not on:
            self.left(project, sub)
            return
        if self._stopped or project.closing or not access.links_shown(project.info, sub.identity):
            return
        watch = self._watches.setdefault(project.rln, _Watch(project))
        watch.pages.add(id(sub))
        if watch.grace is not None:
            watch.grace.cancel()
            watch.grace = None
        if watch.task is None:
            watch.task = asyncio.ensure_future(self._follow(project, watch))
        await self.tell(project, sub)

    async def tell(self, project, sub):
        """What is known now, to a page that opens (a spectator's sends no frame) or comes back."""
        watch = self._watches.get(project.rln)
        if watch is not None and watch.states is not None and access.links_shown(project.info, sub.identity):
            await sub.send(self._event(project, watch, sub.identity))

    def left(self, project, sub):
        """The page of *sub* left the tab, or is gone."""
        watch = self._watches.get(project.rln)
        if watch is None:
            return
        watch.pages.discard(id(sub))
        if not watch.pages and watch.grace is None:
            watch.grace = asyncio.get_running_loop().call_later(GRACE, self._end, project)

    @staticmethod
    def _event(project, watch, identity) -> dict:
        return {'t': EVENT_LINKS, 'states': (None if watch.states is None
                                             else access.visible_links(project.info, watch.states, identity))}

    async def _broadcast(self, project, watch):
        await self.registry.broadcast(project, lambda identity: self._event(project, watch, identity),
                                      only=lambda identity: access.links_shown(project.info, identity))

    async def _follow(self, project, watch):
        wait = RETRY
        while True:
            try:
                proc = await self.runner.start_follower(project.owner, sre_args('links', project.rln,
                                                                                options=('--follow', '--json')))
            except OSError as e:
                log.warning("the links of %s cannot be followed: %s", project.rln, e)
            else:
                try:
                    async for line in proc.stdout:
                        with contextlib.suppress(ValueError, TypeError, KeyError):
                            states = json.loads(line)[params.link_states_keyword]
                            if isinstance(states, dict):
                                watch.states = states
                                wait = RETRY
                                await self._broadcast(project, watch)
                finally:
                    await self._end_process(proc)
                log.info("the links of %s are no longer followed: exit status %s", project.rln, proc.returncode)
            # it ended by itself: the project is being closed, or its engine does not answer
            if watch.states is not None:
                watch.states = None
                await self._broadcast(project, watch)
            await asyncio.sleep(wait)
            wait = min(2 * wait, RETRY_MAX)

    @staticmethod
    async def _end_process(proc):
        """The command ends when its standard input does."""
        proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), STOP_TIMEOUT)
        except TimeoutError:
            await cancel_process(proc, grace=STOP_TIMEOUT)

    def _end(self, project) -> asyncio.Task | None:
        watch = self._watches.pop(project.rln, None)
        if watch is None:
            return None
        if watch.grace is not None:
            watch.grace.cancel()
        task = asyncio.ensure_future(self._end_watch(project, watch))
        self._ending.add(task)
        task.add_done_callback(self._ending.discard)
        return task

    async def _end_watch(self, project, watch):
        watch.task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await watch.task
        if watch.states is not None and project.rln not in self._watches:
            watch.states = None
            await self._broadcast(project, watch)      # an old state is not shown as that of now

    async def stop(self, project):
        """The project is gone."""
        task = self._end(project)
        if task is not None:
            await task

    async def stop_all(self):
        self._stopped = True
        for watch in list(self._watches.values()):
            self._end(watch.project)
        await asyncio.gather(*self._ending, return_exceptions=True)
