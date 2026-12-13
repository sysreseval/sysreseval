"""The test server of aiohttp, doing what a daemon does when its client leaves.

``aiohttp.test_utils`` builds its servers with ``handler_cancellation=True``: the handler of a
request is cancelled as soon as the connection of its client is lost.  ``web.run_app``, which
runs the portal and the agents, leaves that off (its default): the handler goes on and finds
out at its next write, which raises ``ClientConnectionResetError``.  So a test of what a daemon
does when a browser, or the portal, leaves in the middle of an answer needs this server: behind
the plain one the handler is cancelled before it reaches the code under test, and the test
passes or fails for a reason production never meets."""
from aiohttp.test_utils import TestServer
from aiohttp.web import AppRunner


class ServerAsRun(TestServer):
    """``TestServer`` whose handlers outlive their client, as under ``web.run_app``."""

    __test__ = False        # a helper, whatever the name of its base class says to pytest

    async def _make_runner(self, **kwargs):
        kwargs['handler_cancellation'] = False
        return AppRunner(self.app, **kwargs)
