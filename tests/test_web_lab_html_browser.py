"""What a page keeps of the markup a pool host wrote (``web/static/js/lab_html.js``; the
security review of 2026-12-24, finding A2), in a headless Chrome (``web_browser.py``; skipped
without Google Chrome / Chromium, ``SRE_TEST_CHROME`` names one) on a real page of the site,
served by the real portal with its security policy.

Two things are held.  **Honest content is unchanged**: for the texts of real labs rendered by
the functions the agent uses (the course, the questions with their hints and their solutions,
the texts of the forms, the README of a directory) and for the schemas graphviz draws, the
nodes the module builds are those a browser makes of the same text, the ids and the links to
them apart (they get a prefix).  **Hostile content is not there**: for a table of texts and
drawings that bring script, handlers, frames, forms, a base address, style, ids and classes of
the pages, pictures to fetch, other namespaces and the names a form gives its fields, only
listed elements with checked attributes are in the page, nothing ran and the server was asked
for nothing; the same texts set the way of before are asked for by the browser at once (the
control of that negative)."""
import asyncio
import contextlib
import importlib.util
import json
import shutil
import sys
import time
from pathlib import Path

import pytest

aiohttp = pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import test_web_portal as P                                   # noqa: E402  (the harness of the portal)
from web_browser import Browser, IdentityProxy, find_chrome  # noqa: E402

from SRE import lib_sre                                       # noqa: E402
from SRE.common import TranslatedText                         # noqa: E402
from SRE.form_spec import chunks_to_json, parse_form_description, placeholder_label   # noqa: E402
from SRE.informations import resolve_informations, resolve_text                        # noqa: E402
from SRE.instructor_text import markdown_to_html              # noqa: E402
from SRE.schema_graph import build_graph, inline_icons, svg_file_to_data_uri, topology_from_net_scheme   # noqa: E402
from SRE.utils import generate_default_data, lab_module_as_srelab, offline_net_scheme                    # noqa: E402

CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Google Chrome / Chromium found (SRE_TEST_CHROME names one)")

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / 'web'                                            # the real pages, not the stubs of the harness
LABS = ROOT / 'lab' / 'sre'
NEEDS_NEATO = pytest.mark.skipif(not shutil.which('neato'), reason="graphviz is not installed: neato draws the schemas")
BOB = P.who('bob', 'Bob B', group='INFO1')
PNG = 'data:image/png;base64,iVBORw0KGgo='
SVG_ICON = 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4='
SVG_NS = 'http://www.w3.org/2000/svg'

#: Run once in the page: the module under test, its rules, and what the tests ask of the page.
#: `__marks` is where a script or a handler of a text would write; nothing may.
INSTALL = r"""(async () => {
  const base = document.body.dataset.basePath || '';
  const mod = await import(base + '/static/js/lab_html.js');
  const model = await import(base + '/static/js/lab_html_model.js');
  const XHTML = 'http://www.w3.org/1999/xhtml';
  const SVG = 'http://www.w3.org/2000/svg';
  const PREFIX = model.ID_PREFIX;
  window.__marks = [];
  const probe = document.createElement('div');
  probe.id = 'probe';
  document.body.append(probe);

  // where two trees part: the first place where their markup differs
  const difference = (before, after) => {
    const a = before.innerHTML, b = after.innerHTML;
    let i = 0;
    while (i < a.length && i < b.length && a[i] === b[i]) { i += 1; }
    return a === b ? 'the same markup, other nodes'
      : {at: i, browser: a.slice(Math.max(0, i - 60), i + 80), module: b.slice(Math.max(0, i - 60), i + 80)};
  };

  // null when the module builds, in the page, the nodes a browser makes of `html` (ids and the
  // links to them given the prefix); else where they part
  window.honest = (html) => {
    const before = document.implementation.createHTMLDocument('').createElement('div');
    before.innerHTML = html;
    for (const element of before.querySelectorAll('[id]')) { element.id = PREFIX + element.id; }
    for (const link of before.querySelectorAll('a[href^="#"]')) {
      link.setAttribute('href', '#' + PREFIX + link.getAttribute('href').slice(1));
    }
    mod.setLabHtml(probe, html);
    const same = before.isEqualNode(probe.cloneNode(true)) || (() => {
      const copy = probe.cloneNode(true);
      copy.removeAttribute('id');
      return before.isEqualNode(copy);
    })();
    const result = same ? null : difference(before, probe);
    probe.textContent = '';
    return result;
  };

  // the same for a drawing: the comments and the declarations of namespaces are not nodes of
  // the page, the ids get the prefix
  window.honestSvg = (text) => {
    const parsed = new DOMParser().parseFromString(text, 'image/svg+xml');
    const before = parsed.documentElement;
    const walker = parsed.createTreeWalker(before, NodeFilter.SHOW_COMMENT);
    const comments = [];
    while (walker.nextNode()) { comments.push(walker.currentNode); }
    comments.forEach((comment) => comment.remove());
    before.normalize();
    for (const attribute of Array.from(before.attributes)) {
      if (attribute.namespaceURI === 'http://www.w3.org/2000/xmlns/') { before.removeAttributeNode(attribute); }
    }
    for (const element of [before, ...before.querySelectorAll('[id]')]) {
      if (element.hasAttribute('id')) { element.setAttribute('id', PREFIX + element.getAttribute('id')); }
    }
    const made = mod.labSvg(text);
    made.normalize();
    probe.append(made);                       // drawn in the page, as the Schema tab does
    const box = made.getBoundingClientRect();
    const result = before.isEqualNode(made)
      ? {nodes: made.querySelectorAll('g.node').length, images: made.querySelectorAll('image').length,
         drawn: box.width > 0 && box.height > 0}
      : {differs: new XMLSerializer().serializeToString(made).slice(0, 300)};
    probe.textContent = '';
    return result;
  };

  // what of the probe is not a listed element with attributes its rules give back unchanged
  const strangers = (root) => {
    const found = [];
    for (const element of root.querySelectorAll('*')) {
      const tag = element.localName;
      const svg = element.namespaceURI === SVG;
      const own = svg ? model.svgAttributes(tag) : model.htmlAttributes(tag);
      if ((!svg && element.namespaceURI !== XHTML) || own === null) {
        found.push('<' + tag + '>');
        continue;
      }
      for (const attribute of Array.from(element.attributes)) {
        const name = attribute.name, value = attribute.value;
        let kept;
        if (name === 'id') {
          kept = value.startsWith(PREFIX) && model.cleanId(value.slice(PREFIX.length)) === value;
        } else if (!svg && name === 'href' && value.startsWith('#')) {
          kept = model.cleanHref('#' + value.slice(1 + PREFIX.length)) === value;
        } else {
          kept = (svg ? model.cleanSvgAttribute(tag, name, value) : model.cleanHtmlAttribute(tag, name, value)) === value;
        }
        if (!kept) { found.push(tag + ' ' + name + '=' + value); }
      }
    }
    return found;
  };

  // a text shown in the page: its markup afterwards, and what is there that should not be
  window.shown = (html) => {
    mod.setLabHtml(probe, html);
    const result = {html: probe.innerHTML, strangers: strangers(probe)};
    return result;
  };
  window.drawn = (text) => {
    probe.textContent = '';
    let made;
    try {
      made = mod.labSvg(text);
    } catch (e) {
      return {error: e.message};
    }
    probe.append(made);
    return {html: probe.innerHTML, strangers: strangers(probe), namespace: made.namespaceURI};
  };
  window.pageState = () => ({
    marks: window.__marks, base: document.baseURI === window.location.href, title: document.title,
    forms: document.forms.length, frames: window.frames.length,
    // the elements the modules of the page look up are still the page's own
    own: ['probe', 'theme-select'].map((id) => { const e = document.getElementById(id); return e ? e.localName : null; }),
    scripts: document.querySelectorAll('#probe script, #probe style, #probe iframe, #probe form').length,
  });
  return true;
})()"""


@contextlib.asynccontextmanager
async def page_of_the_site(tmp_path):
    """A page of the site (the Projects page of a student, with the policy of the portal) in a
    browser, the module loaded in it: ``(proxy, page)``; ``proxy.paths`` = what the browser
    asked the site for."""
    harness = P.Harness(tmp_path, auth_mode='proxy', web_over=P.PROXY_OVER)
    harness.web_dir = WEB
    async with harness as h:
        proxy = IdentityProxy(f'http://127.0.0.1:{h.client.port}', BOB)
        await proxy.start()
        try:
            async with Browser(CHROME) as browser:
                page = await browser.page(f'{proxy.url}/projects')
                assert await page.evaluate(INSTALL) is True
                yield proxy, page
                await page.close()
        finally:
            await proxy.close()


# ---------------------------------------------------------------------------------------------
# honest content: the texts and the schema of real labs, rendered as the agent renders them
# ---------------------------------------------------------------------------------------------

def load_lab(name: str):
    path = LABS / name
    spec = importlib.util.spec_from_file_location('lab_html_' + path.stem.replace('-', '_'), path)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(ROOT / 'lib'))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(ROOT / 'lib'))
    return module


@contextlib.contextmanager
def as_a_project_of_an_instructor():
    """A lab built in the block keeps its ``instructor()`` texts, as the project of an
    instructor does (a ``NetScheme`` reads that in the markers of its project: the project of
    an offline build has none)."""
    real = lib_sre.set_instructor_context
    lib_sre.set_instructor_context = lambda active: real(True)
    real(True)
    try:
        yield
    finally:
        lib_sre.set_instructor_context = real
        real(False)


def built(name: str):
    """The lab *name* of ``lab/sre`` graded once offline, as ``sre check`` builds it, with the
    texts of an instructor: ``(module, grade, net_scheme)``."""
    module = load_lab(name)
    with lab_module_as_srelab(module), as_a_project_of_an_instructor():
        net_scheme = offline_net_scheme(module, generate_default_data(module), Path(name).stem)
        net_scheme.instructor_texts = True
        grade = module.Grade(net_scheme=net_scheme)
        grade._default_language = getattr(module, 'default_language', 'en')
        grade.reset_before_grade()
        grade.grade()
    return module, grade, net_scheme


def texts_of(name: str) -> dict:
    """Every text a page of a project of the lab *name* may be sent, as the agent renders it
    (``projectview.sanitise()``): the course and each question in each language, for an
    instructor (the solutions and every hint), for a student who took no hint and for one who
    took them all; the texts of the forms the same."""
    module, grade, net_scheme = built(name)
    default = getattr(module, 'default_language', 'en')
    informations, numbering = resolve_informations(TranslatedText.from_value(net_scheme.informations, default))
    texts = [('course', informations, False)]
    for question in grade.get_questions_ordered():
        description = resolve_text(TranslatedText.from_value(question.description, default), numbering)
        kind = getattr(question.question_type, 'value', question.question_type)
        texts.append((question.question_hash[:8], description, kind == 'form'))
    languages = {default, 'en'} | {lang for _, text, _ in texts for lang in text.keys() if isinstance(lang, str)}
    pieces = {}
    for lang in sorted(languages):
        priority = list(dict.fromkeys([lang, 'en', default]))
        for kind, text, is_form in texts:
            source = text.resolve_priority(priority)
            for show, hints in ((True, None), (False, 0), (False, None)):
                pieces[f'{name}/{lang}/{kind}/{show}/{hints}'] = markdown_to_html(source, show_instructor=show, hints=hints)
                if is_form:
                    chunks = parse_form_description(source, placeholder=placeholder_label(text, priority))
                    for i, chunk in enumerate(chunks_to_json(chunks, show_instructor=show, hints=hints)):
                        if chunk.get('type') == 'text':
                            pieces[f'{name}/{lang}/{kind}/{show}/{hints}/chunk {i}'] = chunk['html']
    return pieces


def schemas_of(name: str) -> dict:
    """The schema of the lab *name* as the agent draws it for the Schema tabs: with icons and
    with plain shapes, light and dark, with the hidden machines and without."""
    _, _, net_scheme = built(name)
    topology = topology_from_net_scheme(net_scheme)
    drawings = {}
    for icons in (True, False):
        for dark in (False, True):
            for hidden in (False, True):
                graph = build_graph(topology, use_icons=icons, include_hidden=hidden, dark=dark)
                svg = graph.pipe(format='svg').decode('utf-8')
                drawings[f'{name}/icons={icons}/dark={dark}/hidden={hidden}'] = (
                    inline_icons(svg, svg_file_to_data_uri) if icons else svg)
    return drawings


#: Written for this test: what markdown and the marks of a lab produce, in one text.
SAMPLE = """\
# A title

A paragraph with *emphasis*, **strong**, `code`, a [link](https://example.org/a?b=c#d), an anchor
<a id="sec.2"></a> and a [link to it](#sec.2).

## A list

1. one
2. two
    - nested `x`
    - nested *y*

> quoted

| left | centre | right |
|:-----|:------:|------:|
| a    |   b    |     c |

```yaml
key: value   # a comment <not a tag>
```

```
plain <b>not bold</b> & more
```

---

A line with an entity &amp; a less-than sign: 1 < 2, and <kbd>Ctrl</kbd>+<kbd>C</kbd>.
"""


class TestHonestContent:
    """The nodes the module builds are those a browser makes of the same text."""

    @staticmethod
    def compare(tmp_path, pieces: dict) -> dict:
        """``{name: where it parts}`` for the pieces the module does not build as a browser."""
        async def go():
            async with page_of_the_site(tmp_path) as (proxy, page):
                wrong = {}
                for name, html in pieces.items():
                    found = await page.evaluate(f'window.honest({json.dumps(html)})')
                    if found is not None:
                        wrong[name] = found
                assert await page.evaluate('window.pageState().marks') == []
                assert page.errors == [], page.errors
                return wrong
        return P.run(go())

    def test_what_markdown_writes(self, tmp_path):
        html = markdown_to_html(SAMPLE)
        # the sample holds what it says: a test of nothing otherwise
        for piece in ('<h1>', '<h2>', '<em>', '<strong>', '<code>', '<a href="https://example.org/a?b=c#d">',
                      '<a id="sec.2">', '<a href="#sec.2">', '<ol>', '<ul>', '<blockquote>', '<table>', '<thead>',
                      '<th style="text-align: left;">', '<td style="text-align: center;">',
                      '<td style="text-align: right;">', '<pre><code class="language-yaml">', '<hr', '<kbd>',
                      '&lt;not a tag&gt;', '&amp;'):
            assert piece in html, piece
        assert self.compare(tmp_path, {'sample': html, 'empty': '', 'text alone': 'no tag at all'}) == {}

    def test_the_readmes_of_the_lab_tree(self, tmp_path):
        readmes = sorted(path for path in LABS.rglob('README*.md') if path.is_file())
        assert len(readmes) >= 3, readmes
        pieces = {str(path.relative_to(LABS)): markdown_to_html(path.read_text(encoding='utf-8')) for path in readmes}
        assert all(html.strip() for html in pieces.values())
        assert self.compare(tmp_path, pieces) == {}

    #: a lab, and what its texts hold among other things (a test of nothing otherwise)
    LABS_READ = {
        'dhcp.py': ('class="instructor"', 'class="lab-hint"', '<a id="', '<a href="#', '<table>', '<pre><code>'),
        'ospf.py': ('class="instructor"', '<a id="', '<a href="#', '<h3>'),
        'dns1.py': ('<h4>', '<a id="', '<a href="#', '<ol>'),
        'ssh.py': ('<hr', '<h2>', '<em>'),
    }

    @pytest.mark.parametrize('name', sorted(LABS_READ))
    def test_the_texts_of_a_lab(self, tmp_path, name):
        """The course with its numbered sections and its table of contents, the questions with
        the solutions of an instructor and the hints, the texts of the forms: in every language
        of the lab."""
        pieces = texts_of(name)
        assert len(pieces) >= 12
        together = ''.join(pieces.values())
        assert [piece for piece in self.LABS_READ[name] if piece not in together] == []
        assert self.compare(tmp_path, pieces) == {}

    def test_the_anchors_of_a_course_still_work(self, tmp_path):
        """An id of a text gets the prefix and a link to it the same: the link of a table of
        contents still names an element of the text, and only one."""
        pieces = texts_of('dhcp.py')
        course = next(html for name, html in pieces.items() if '/course/True/' in name)

        async def go():
            async with page_of_the_site(tmp_path) as (proxy, page):
                return await page.evaluate(f"""(() => {{
                  window.shown({json.dumps(course)});
                  const probe = document.getElementById('probe');
                  const links = [...probe.querySelectorAll('a[href^="#"]')];
                  const targets = links.map((a) => document.querySelectorAll('[id="' + a.getAttribute('href').slice(1) + '"]'));
                  return {{links: links.length, found: targets.filter((t) => t.length === 1).length,
                          inside: targets.filter((t) => t.length === 1 && probe.contains(t[0])).length,
                          prefixed: links.every((a) => a.getAttribute('href').startsWith('#labtext-')),
                          ids: [...probe.querySelectorAll('[id]')].every((e) => e.id.startsWith('labtext-'))}};
                }})()""")
        state = P.run(go())
        assert state['links'] >= 5 and state['found'] == state['inside'] == state['links'], state
        assert state['prefixed'] and state['ids'], state

    @NEEDS_NEATO
    @pytest.mark.parametrize('name', ['dhcp.py', 'ospf.py'])
    def test_the_schema_of_a_lab(self, tmp_path, name):
        """What graphviz writes is kept whole: every shape, text, icon and colour of the
        drawing, in its eight forms."""
        drawings = schemas_of(name)
        assert len(drawings) == 8

        async def go():
            async with page_of_the_site(tmp_path) as (proxy, page):
                await page.wait_for("document.readyState === 'complete'", what="the page loaded with its own pictures")
                asked = len(proxy.paths)
                results = {key: await page.evaluate(f'window.honestSvg({json.dumps(svg)})') for key, svg in drawings.items()}
                assert await page.evaluate('window.pageState().marks') == [] and page.errors == [], page.errors
                # an icon is a picture inside the drawing: the site was asked for none
                await asyncio.sleep(0.5)
                assert [path for path in proxy.paths[asked:] if path.endswith(('.svg', '.png'))] == []
                return results
        results = P.run(go())
        assert [key for key, result in results.items() if 'differs' in result] == [], results
        for key, result in results.items():
            assert result['drawn'] and result['nodes'] >= 5, (key, result)
            assert (result['images'] >= 5) == ('icons=True' in key), (key, result)


# ---------------------------------------------------------------------------------------------
# hostile content
# ---------------------------------------------------------------------------------------------

MARK = "window.__marks.push('ran')"
DEEP = 5000
#: (a text a host may send, what the page holds afterwards).  A text never runs, asks for
#: nothing, and brings no element, attribute, id or class of the pages.
HOSTILE_TEXTS = [
    # script, in every dress
    (f'<p>ok</p><script>{MARK}</script>', '<p>ok</p>'),
    (f'<img src="/hostile-img" onerror="{MARK}">', '<img>'),
    (f'<a href="javascript:{MARK}">x</a>', '<a>x</a>'),
    (f'<a href=" JaVaScRiPt:{MARK}">x</a>', '<a>x</a>'),
    ('<a href="data:text/html,<script>1</script>">x</a>', '<a>x</a>'),
    (f'<input autofocus onfocus="{MARK}">', ''),
    (f'<details open ontoggle="{MARK}"><summary>s</summary>d</details>', '<details open=""><summary>s</summary>d</details>'),
    (f'<body onload="{MARK}"><p>b</p>', '<p>b</p>'),
    (f'<marquee onstart="{MARK}">m</marquee><font color="red">f</font>', 'mf'),
    (f'<noscript><p title="</noscript><img src=/hostile-noscript onerror={MARK}>">x</p></noscript>', ''),
    (f'<template><script>{MARK}</script><p>inside</p></template>after', 'after'),
    (f'<xmp><script>{MARK}</script></xmp>', f'&lt;script&gt;{MARK}&lt;/script&gt;'),
    # another document, another address
    ('<base href="https://elsewhere.example/"><a href="/projects">x</a>', '<a>x</a>'),
    ('<base target="_top">after', 'after'),
    ('<meta http-equiv="refresh" content="0;url=/hostile-refresh">after', 'after'),
    ('<iframe src="/hostile-frame"></iframe><object data="/hostile-object"></object><embed src="/hostile-embed">', ''),
    ('<iframe srcdoc="&lt;script&gt;parent.__marks.push(1)&lt;/script&gt;"></iframe>', ''),
    ('<frameset><frame src="/hostile-frame2"></frameset>', ''),
    ('<link rel="stylesheet" href="/hostile-css"><link rel="prefetch" href="/hostile-prefetch">', ''),
    ('<video src="/hostile-video" autoplay></video><audio src="/hostile-audio"></audio>', ''),
    ('<a href="//elsewhere.example/x">a</a><a href="/api/language">b</a>', '<a>a</a><a>b</a>'),
    ('<a href="https://example.org/x" rel="opener" target="_top" ping="/hostile-ping" download>ext</a>',
     '<a href="https://example.org/x">ext</a>'),
    # a form of another site in the page, or over it
    ('<form action="https://elsewhere.example/steal" method="post"><input name="login" value="x">'
     '<input type="password" name="password"><button>Sign in</button></form>', 'Sign in'),
    ('<button formaction="/hostile-formaction">b</button><input type="image" src="/hostile-image-input">', 'b'),
    ('<form id="f"></form><input form="f" name="x"><textarea form="f">t</textarea>', ''),
    ('<select><option>x</option></select><textarea><script>1</script></textarea>', ''),
    ('<style>body { display: none }</style><p style="position:fixed;top:0;left:0;width:100%;height:100%;'
     'z-index:99999;background:white">cover</p>', '<p>cover</p>'),
    ('<div style="background-color:#fff;position:fixed;inset:0;color:red">x</div>',
     '<div style="background-color:#fff;color:red">x</div>'),
    ('<p style="background-image:url(/hostile-background)">x</p>', '<p>x</p>'),
    # the names and the classes of the pages
    ('<div class="modal notice-bar" id="labs">x</div>', '<div id="labtext-labs">x</div>'),
    ('<a id="theme-select" name="getElementById">x</a>', '<a id="labtext-theme-select">x</a>'),
    ('<img name="body"><img name="cookie"><img id="probe">', '<img><img><img id="labtext-probe">'),
    ('<p id="a b">x</p><p id="' + 'x' * 65 + '">y</p>', '<p>x</p><p>y</p>'),
    ('<p is="x-own" contenteditable hidden tabindex="0" data-action="close" lang="fr" dir="rtl" draggable="true" '
     'accesskey="a" popover inert slot="s">p</p>', '<p>p</p>'),
    (f'<a href="#x" target="_top" onclick="{MARK}">x</a>', '<a href="#labtext-x">x</a>'),
    # pictures: none is fetched
    ('<img src="https://elsewhere.example/a.png"><img src="/hostile-img2"><img src="' + SVG_ICON + '">'
     '<img srcset="/hostile-srcset 2x">', '<img><img><img><img>'),
    (f'<img src="{PNG}" alt="pic" width="10" height="10" onload="{MARK}">',
     f'<img src="{PNG}" alt="pic" width="10" height="10">'),
    ('<picture><source srcset="/hostile-source"><img src="/hostile-picture"></picture>', '<img>'),
    # other namespaces, with all they hold
    (f'<svg><script>{MARK}</script><a xlink:href="javascript:1"><text>t</text></a>'
     f'<image href="/hostile-svg-image"/></svg>after', 'after'),
    (f'<svg><foreignObject><p onclick="{MARK}">html in svg</p></foreignObject></svg>after', 'after'),
    (f'<math><mtext><script>{MARK}</script></mtext><annotation-xml encoding="text/html"><p>x</p></annotation-xml>'
     f'</math>after', 'after'),
    (f'<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=/hostile-mxss onerror={MARK}&gt;">',
     ''),
    # the fields of a form take the names the tree is read by
    ('<form><input name="attributes"><input name="childNodes"><input name="firstChild"><input name="nextSibling">'
     '<input name="nodeType"><input name="namespaceURI"><input name="localName"><input name="parentNode">'
     f'<p onclick="{MARK}">kept</p><script>{MARK}</script></form>', '<p>kept</p>'),
    # what stays is what a browser shows of it
    ('<p>a<!-- a comment -->b</p>', '<p>ab</p>'),
    ('<interface>eth0</interface> and <réseau>', 'eth0 and '),
    ('<div><p>unclosed<div>nested', '<div><p>unclosed</p><div>nested</div></div>'),
    ('plain text & <b>bold</b>', 'plain text &amp; <b>bold</b>'),
    ('<table><tr><td colspan="2" style="text-align:center" onmouseover="1">c</td></tr></table>',
     '<table><tbody><tr><td colspan="2" style="text-align:center">c</td></tr></tbody></table>'),
    ('<span class="instructor" style="color:#b00020;background-color:#ffe3e3">sol</span>',
     '<span class="instructor" style="color:#b00020;background-color:#ffe3e3">sol</span>'),
]
#: What is no text at all: shown as nothing.
NO_TEXT = ['null', 'undefined', '7', '{}', '[]', 'true']
#: The paths a hostile text names: the server must be asked for none.
HOSTILE_PATH = 'hostile-'

SVG_OPEN = f'<svg xmlns="{SVG_NS}" xmlns:xlink="http://www.w3.org/1999/xlink" width="10pt" height="10pt" viewBox="0 0 10 10">'
#: (a drawing a host may send, the markup of the page afterwards).
HOSTILE_DRAWINGS = [
    (f'{SVG_OPEN}<script>{MARK}</script><g id="graph0" class="graph" onclick="{MARK}"><title>g</title>'
     f'<path d="M0,0L1,1" stroke="black" style="stroke:red"/></g></svg>',
     '<svg width="10pt" height="10pt" viewBox="0 0 10 10"><g id="labtext-graph0" class="graph"><title>g</title>'
     '<path d="M0,0L1,1" stroke="black"></path></g></svg>'),
    (f'{SVG_OPEN}<style>svg {{ display: none }}</style><defs><linearGradient id="x"/></defs>'
     f'<foreignObject><body xmlns="http://www.w3.org/1999/xhtml"><img src="/hostile-svg-img" onerror="{MARK}"/>'
     f'<iframe src="/hostile-svg-frame"/></body></foreignObject>'
     f'<a xlink:href="javascript:{MARK}"><text x="1" y="1">t</text></a>'
     f'<image xlink:href="/hostile-svg-image" width="10" height="10"/>'
     f'<image href="https://elsewhere.example/x.svg" x="1"/><use href="#labtext-graph0"/>'
     f'<animate attributeName="href" values="javascript:1"/><set attributeName="onclick" to="{MARK}"/>'
     f'<polygon points="0,0 1,1" fill="url(#x)" stroke="url(/hostile-svg-paint)"/>'
     f'<text x="2" y="2" onload="{MARK}" font-family="Times,serif">kept</text></svg>',
     '<svg width="10pt" height="10pt" viewBox="0 0 10 10"><image width="10" height="10"></image>'
     '<image x="1"></image><polygon points="0,0 1,1"></polygon>'
     '<text x="2" y="2" font-family="Times,serif">kept</text></svg>'),
    # the text of an element is text
    (f'{SVG_OPEN}<title><![CDATA[<b onclick="{MARK}">x</b>]]></title></svg>',
     f'<svg width="10pt" height="10pt" viewBox="0 0 10 10"><title>&lt;b onclick="{MARK}"&gt;x&lt;/b&gt;</title></svg>'),
    # what an XML document may bring besides its elements
    (f'<?xml version="1.0"?><?xml-stylesheet href="/hostile-xsl" type="text/xsl"?>'
     f'<!DOCTYPE svg [<!ENTITY ext SYSTEM "/hostile-entity">]>{SVG_OPEN}<!-- a comment --><title>t</title></svg>',
     '<svg width="10pt" height="10pt" viewBox="0 0 10 10"><title>t</title></svg>'),
    (f'<svg xmlns="{SVG_NS}" width="100%" height="100%" onload="{MARK}" style="position:fixed"><title>t</title></svg>',
     '<svg><title>t</title></svg>'),
    # an attribute is known by its namespace, not by the prefix it is written with
    (f'<svg xmlns="{SVG_NS}" xmlns:xlink="urn:example:other" xmlns:x="http://www.w3.org/1999/xlink">'
     f'<image xlink:href="{PNG}" width="1"/><image x:href="{PNG}" width="2"/></svg>',
     f'<svg><image width="1"></image><image xlink:href="{PNG}" width="2"></image></svg>'),
]
#: What is no drawing: refused, nothing of it reaches the page.
NOT_DRAWINGS = [
    f'<html xmlns="http://www.w3.org/1999/xhtml"><body><script>{MARK}</script></body></html>',
    f'<!DOCTYPE html><html><body><script>{MARK}</script><p>a page</p></body></html>',
    'no markup at all', '', '<svg width="1"/>',                       # the last: an svg of no namespace
    # a drawing that does not parse, whatever was read of it before the error
    f'<svg xmlns="{SVG_NS}"><unclosed></svg>', f'<svg xmlns="{SVG_NS}"><title>t</title></svg>more',
    f'<svg xmlns="{SVG_NS}"><title>&nope;</title></svg>', f'<svg xmlns="{SVG_NS}"><title>t</title>',
    f'<svg xmlns="{SVG_NS}"><script>{MARK}</script><title>t</title></svg><svg xmlns="{SVG_NS}"/>',
    f'<x xmlns="{SVG_NS}"><script>{MARK}</script></x>',
    f'<g xmlns="{SVG_NS}"><title>a kept element, but no drawing</title></g>',
]


class TestHostileContent:
    def test_a_text(self, tmp_path):
        async def go():
            async with page_of_the_site(tmp_path) as (proxy, page):
                before = await page.evaluate('window.pageState()')
                assert before == {'marks': [], 'base': True, 'title': before['title'], 'forms': before['forms'],
                                  'frames': 0, 'own': ['div', 'select'], 'scripts': 0}
                wrong = []
                for text, expected in HOSTILE_TEXTS:
                    result = await page.evaluate(f'window.shown({json.dumps(text)})')
                    if result != {'html': expected, 'strangers': []}:
                        wrong.append((text, result))
                assert wrong == []
                for value in NO_TEXT:
                    assert await page.evaluate(f'window.shown({value})') == {'html': '', 'strangers': []}, value
                # a nesting no recursion would survive: the browser keeps what it keeps of it
                deep = await page.evaluate(f"""(() => {{
                  const result = window.shown('<div>'.repeat({DEEP}) + 'deep' + '</div>'.repeat({DEEP}));
                  const probe = document.getElementById('probe');
                  return [result.strangers, probe.textContent, probe.querySelectorAll('div').length];
                }})()""")
                assert deep == [[], 'deep', DEEP]
                # a text is one node, as a parser leaves it, also where a comment, a dropped
                # element or the tags of an unknown one were between its pieces (the selection of
                # a presenter is told by the places of the nodes and offsets in them)
                pieces = await page.evaluate("""(() => {
                  window.shown('one<!-- gone -->two<interface>three</interface>four<script>x</script>five<b>six</b>seven');
                  return Array.from(document.getElementById('probe').childNodes,
                                    (node) => node.nodeType + ':' + (node.nodeType === 3 ? node.data : node.localName));
                })()""")
                assert pieces == ['3:onetwothreefourfive', '1:b', '3:seven']
                await page.evaluate("window.shown('')")
                await asyncio.sleep(1.0)            # the time for a request or a handler, had there been one
                assert await page.evaluate('window.pageState()') == before
                assert [path for path in proxy.paths if HOSTILE_PATH in path] == []
                assert page.errors == [], page.errors
        P.run(go())

    def test_a_drawing(self, tmp_path):
        async def go():
            async with page_of_the_site(tmp_path) as (proxy, page):
                before = await page.evaluate('window.pageState()')
                wrong = []
                for text, expected in HOSTILE_DRAWINGS:
                    result = await page.evaluate(f'window.drawn({json.dumps(text)})')
                    if result != {'html': expected, 'strangers': [], 'namespace': SVG_NS}:
                        wrong.append((text, result))
                assert wrong == []
                for text in NOT_DRAWINGS:
                    assert await page.evaluate(f'window.drawn({json.dumps(text)})') == {'error': 'not an SVG document'}, text
                for value in NO_TEXT:
                    assert await page.evaluate(f'window.drawn({value})') == {'error': 'not an SVG document'}, value
                # nor what only reads as a drawing: a text is a string, nothing else is parsed
                reads_as_one = '({toString: () => %s})' % json.dumps(f'{SVG_OPEN}<title>t</title></svg>')
                assert await page.evaluate(f'window.drawn({reads_as_one})') == {'error': 'not an SVG document'}
                assert await page.evaluate(f'window.shown({reads_as_one})') == {'html': '', 'strangers': []}
                await asyncio.sleep(1.0)
                assert await page.evaluate('window.pageState()') == before
                assert [path for path in proxy.paths if HOSTILE_PATH in path] == []
                assert page.errors == [], page.errors
        P.run(go())

    def test_the_same_texts_set_the_way_of_before_are_asked_for(self, tmp_path):
        """The control of "the server was asked for nothing": the picture, the frame, the style
        sheet and the film of the same texts, put in the page as a text was before, are asked
        for by the browser at once (the policy of the pages allows what comes from the site)."""
        texts = ''.join(text for text, _ in HOSTILE_TEXTS if 'http-equiv' not in text)
        wanted = {'/hostile-img', '/hostile-frame', '/hostile-css', '/hostile-img2'}

        async def go():
            async with page_of_the_site(tmp_path) as (proxy, page):
                await page.evaluate(f"(() => {{ const e = document.createElement('div'); document.body.append(e);"
                                    f" e.innerHTML = {json.dumps(texts)}; return true; }})()")
                deadline = time.monotonic() + 10
                while not wanted <= set(proxy.paths):
                    assert time.monotonic() < deadline, sorted(path for path in proxy.paths if HOSTILE_PATH in path)
                    await asyncio.sleep(0.05)
                # and the form, the fields named as the tree is read, the ids of the page are there
                state = await page.evaluate("""[document.forms.length > 2, !!document.querySelector('div.modal#labs'),
                                               document.querySelectorAll('[id="theme-select"]').length]""")
                assert state == [True, True, 2]
        P.run(go())
