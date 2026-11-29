"""The headless Chrome of the browser tests (``web_browser.py``; skipped without Google Chrome /
Chromium, ``SRE_TEST_CHROME`` names one) leaves nothing on the machine.  The profile and the
temporary files Chrome makes for itself are in one directory of the browser, removed when the
browser is closed, once every process of that Chrome is gone.  On Linux a run of the web tests
left a profile now and then, removed under processes still writing in it, and two directories
of Chrome's own per browser in ``/tmp``."""
import asyncio
import os
import sys

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

from web_browser import Browser, find_chrome, PROC     # noqa: E402

CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")
PAGE = 'data:text/html,<title>t</title><p id="p">a page</p>'


class TestNothingLeft:
    def test_one_directory_removed_with_the_browser(self):
        async def go():
            async with Browser(CHROME) as browser:
                page = await browser.page(PAGE)
                assert await page.evaluate("document.getElementById('p').textContent") == 'a page'
                directory = browser.directory
                # the profile is in the directory of the browser, which is the browser's alone
                assert os.path.dirname(browser.profile) == directory and os.path.isdir(browser.profile)
                assert os.path.basename(directory).startswith('sre-chrome-')
                assert os.path.isfile(os.path.join(browser.profile, 'DevToolsActivePort'))
                if sys.platform != 'darwin':
                    # Chrome makes its own temporary directories there too, not beside the browser's
                    # (what /proc tells of its environment is no help: Chrome writes its title over it)
                    tmp = os.path.join(directory, 'tmp')
                    for _ in range(100):
                        if os.listdir(tmp):
                            break
                        await asyncio.sleep(0.1)
                    assert os.listdir(tmp), "Chrome made no temporary directory in the one it was given"
                if os.path.isdir(PROC):
                    # the processes of this Chrome are known by the profile they are given
                    others = browser._processes()
                    assert others and browser.process.pid in others and os.getpid() not in others
            assert not os.path.exists(directory)
            assert browser._processes() == []
        asyncio.run(go())

    def test_a_browser_that_does_not_start(self, tmp_path):
        """A program that is no browser: the error, and no directory left behind."""
        program = tmp_path / 'not-a-browser'
        program.write_text('#!/bin/sh\nexit 3\n')
        program.chmod(0o755)
        browser = Browser(str(program), timeout=5.0)

        async def go():
            with pytest.raises(Exception, match='Chrome exited with status 3'):
                async with browser:
                    pass
        asyncio.run(go())
        assert browser.directory and not os.path.exists(browser.directory)
