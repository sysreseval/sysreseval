"""What a browser does with the answer of a pool host that is no file but a page with a script
(the security review of 2026-12-24, finding A1), in a headless Chrome (``web_browser.py``;
skipped without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one) on the real pages of
``web/`` served by the real portal.

The page of the host tells that its script ran in three ways: the title of its document, a key
in the storage of the site (what a script of the site may do), a message to the page that
frames it.  Opened as a document or in a frame of a page of the site, the address of a schema
must leave none of the three: the browser saves a file.

And with a real agent behind the same portal, what the pages do with these answers is
unchanged: the Schema tab draws the schema, *Export Schema to PDF* saves the file under the name
the agent gave it."""
import asyncio
import contextlib
import json
import shutil
import time
from pathlib import Path
from urllib.parse import quote

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
import test_web_hostile_host as H                             # noqa: E402  (the same portal before a scripted host)
from web_browser import Browser, IdentityProxy, find_chrome  # noqa: E402

CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")

WEB = Path(__file__).resolve().parents[1] / 'web'            # the real pages, not the stubs of the harness
BOB = P.who('bob', 'Bob B', group='INFO1')
STORAGE_KEY = 'sreweb.hostile'
#: A page that says it ran, harmlessly: its title, a key in the storage of its origin, a message
#: to the page that frames it.
HOSTILE = (b'<!DOCTYPE html><html><body><p id="shown">not the schema</p><script>'
           b'document.title = "ran";'
           b'try { localStorage.setItem("' + STORAGE_KEY.encode() + b'", location.pathname); } catch (e) {}'
           b'try { parent.postMessage("the script of the host ran", "*"); } catch (e) {}'
           b'</script></body></html>')
LISTEN = ("(() => { window.heard = []; window.addEventListener('message', (e) => window.heard.push(String(e.data)));"
          " return true; })()")
MARKS = f"[window.heard, localStorage.getItem({json.dumps(STORAGE_KEY)})]"
# the project page: its tab bar and the nodes of the schema graphviz drew (null while it loads)
TABBAR_SHOWN = "!document.getElementById('tabbar').hidden && document.querySelectorAll('#tabbar [role=tab]').length > 0"
SCHEMA_NODES = """(() => { const svg = document.querySelector('#panes > [role=tabpanel]:not([hidden]) .schema-view svg');
  return svg ? [...svg.querySelectorAll('g.node > title')].map((t) => t.textContent).sort() : null; })()"""
PDF_LINK = """(() => { const a = document.getElementById('schema-pdf-link');
  return !a.hidden && a.getAttribute('href').includes('/schema.pdf'); })()"""


@contextlib.asynccontextmanager
async def browsing(tmp_path, harness, identity):
    """The portal of *harness* on the real web directory, the identity proxy making the browser
    *identity*, and a browser that saves what it downloads in a directory of the test:
    ``(h, browser, url, downloads)``."""
    harness.web_dir = WEB
    downloads = tmp_path / 'downloads'
    downloads.mkdir()
    async with harness as h:
        proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', identity)
        await proxy.start()
        try:
            async with Browser(CHROME) as browser:
                await browser.send('Browser.setDownloadBehavior', {'behavior': 'allow', 'downloadPath': str(downloads)})
                yield h, browser, proxy.url, downloads
        finally:
            await proxy.close()


async def saved_file(downloads: Path, timeout: float = 10.0, *, told=None) -> Path:
    """The one file the browser saved (waited for; a download in progress has another name)."""
    deadline = time.monotonic() + timeout
    while True:
        files = [f for f in downloads.iterdir() if not f.name.endswith('.crdownload') and not f.name.startswith('.')]
        if files:
            assert len(files) == 1, files
            return files[0]
        if time.monotonic() >= deadline:
            raise AssertionError(f"the browser saved no file: {await told() if told else ''}")
        await asyncio.sleep(0.1)


class TestAPageInPlaceOfTheSchema:
    def test_it_is_saved_as_a_file_and_never_shown(self, tmp_path):
        """The address of the drawing of a schema, whose host answers a page: opened as a
        document, then put in a frame of a page of the site."""
        address = f"/api/projects/a01/{quote(H.RLN, safe='')}/schema.svg"

        async def go():
            async with browsing(tmp_path, H.Harness(tmp_path, page=HOSTILE), BOB) as (h, browser, url, downloads):
                site = await browser.page(f'{url}/projects')
                await site.evaluate(LISTEN)
                assert await site.evaluate(MARKS) == [[], None]

                # opened as a document: no document is made of it, a file is saved
                tab = await browser.page()

                async def what_the_tab_shows():
                    return await tab.evaluate("[location.href, document.title, document.body.textContent]")

                await browser.send('Page.navigate', {'url': url + address}, session_id=tab.session_id)
                saved = await saved_file(downloads, told=what_the_tab_shows)
                assert saved.name == 'schema.svg' and saved.read_bytes() == HOSTILE
                assert h.host.asked == [f'/v1/projects/{H.RLN}/schema.svg']
                assert await what_the_tab_shows() == ['about:blank', '', '']
                assert await site.evaluate(MARKS) == [[], None]

                # in a frame of a page of the site
                await site.evaluate(f"(() => {{ const f = document.createElement('iframe'); f.id = 'hostile';"
                                    f" f.src = {json.dumps(address)}; document.body.append(f); return true; }})()")
                deadline = time.monotonic() + 10
                while len(h.host.asked) < 2:
                    assert time.monotonic() < deadline, "the frame never asked for its address"
                    await asyncio.sleep(0.05)
                await asyncio.sleep(1.0)        # the time for a script to run, had the answer been a document
                assert await site.evaluate(MARKS) == [[], None]
                assert await site.evaluate("(() => { const d = document.getElementById('hostile').contentDocument;"
                                           " return d === null ? null : [d.title, d.body.textContent]; })()") in (None, ['', ''])
                await tab.close()
                await site.close()
        P.run(go())


@pytest.mark.skipif(not shutil.which('neato'), reason="graphviz is not installed: the agent draws the schema with neato")
class TestTheSchemaOfARealAgent:
    def test_the_tab_draws_it_and_the_pdf_is_saved_under_its_name(self, tmp_path):
        async def go():
            harness = P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER)
            async with browsing(tmp_path, harness, BOB) as (h, browser, url, downloads):
                resp = await h.client.post('/api/projects', json={'lab': 'sre/dhcp.py'}, headers={**BOB, **P.CSRF})
                result = [json.loads(line) for line in (await resp.text()).splitlines()][-1]
                assert result['status'] == 'created', result
                page = await browser.page(f"{url}/projects/a01/{quote(result['running_lab_name'], safe='')}")
                await page.wait_for(TABBAR_SHOWN, what="the tab bar of the project page")
                await page.click('#tabbar [data-tab="schema"]')
                schema = await page.wait_for(SCHEMA_NODES, what="the drawing of the Schema tab")
                assert 'm1' in schema and 'm2' in schema, schema
                await page.wait_for(PDF_LINK, what="the Export Schema to PDF link")
                await page.click('#schema-pdf-link')
                saved = await saved_file(downloads)
                assert saved.name == 'dhcp_schema.pdf' and saved.read_bytes().startswith(b'%PDF')
                assert page.errors == [], page.errors
                await page.close()
        P.run(go())
