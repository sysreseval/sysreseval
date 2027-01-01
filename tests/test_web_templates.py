"""Tests of the browser side of the web front-end (``web/``): the Jinja2 templates render
without a server, reference existing static files, every ``_("...")`` string of the templates
and of the JavaScript has a French translation, and every JavaScript module parses.  The pure
modules (the lab tree, the group keys, the exam form, the terminal windows) run under node or bun,
or under bun in a container when the machine has neither (``SRE_TEST_JS``, below)."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
jinja2 = pytest.importorskip('jinja2', reason="jinja2 is not installed: the web front-end needs it: "
                              "run `make venv` (or pip install aiohttp jinja2 aiohttp-jinja2 ldap3 in the venv)")

from SRE import params  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / 'web'
TEMPLATES = WEB / 'templates'
STATIC = WEB / 'static'
JS = STATIC / 'js'
#: the languages of the catalogs of the web front-end (TRANSLATION_LANGS of the Makefile; the
#: catalogs agree with the French one: tests/test_translation_catalogs.py)
PO_LANGS = ('fr', 'de')


def po_of(lang: str) -> Path:
    return ROOT / 'locale' / lang / 'LC_MESSAGES' / 'sreweb.po'


#: SRE_TEST_JS: how the tests running a module of web/static/js (TestLabTreeOrder, TestGroupsModel,
#: TestExamsForm, TestTerminalGeometry) get a JavaScript runtime.  Unset: node, then bun, on the
#: PATH, the tests skipped without.  `docker` / `docker:<image>`: bun in a throwaway container of
#: the oven/bun image (pulled when missing), what the Makefile passes on a machine with neither
#: node nor bun; skipped without a reachable Docker daemon (root or the docker group).  Anything
#: else: the name on the PATH, or the path, of a runtime.
JS_RUNTIME_ENV = 'SRE_TEST_JS'
JS_DOCKER = 'docker'
JS_DOCKER_IMAGE = 'oven/bun:1-alpine'
JS_DOCKER_PULL_TIMEOUT = 600        # seconds: the image is 115 MB on disk
JS_DOCKER_PROBE_TIMEOUT = 30        # the daemon, the presence of the image, one run

#: the vendored files of `make xterm` / `make novnc` are not committed: a missing one is not an error here
VENDORED = ('vendor/xterm/', 'vendor/novnc/')

# _("...") / _('...') with the usual escapes, in a template or a JavaScript module
TRANSLATED_STRING = re.compile(r"""_\(\s*(['"])((?:\\.|(?!\1).)*)\1""")
STATIC_REFERENCE = re.compile(r"""['"(](/static/[^'")\s]+)""")
# the escapes of a .po string (and of the JavaScript / template literals checked against it)
PO_ESCAPE = re.compile(r'\\(.)')
PO_ESCAPES = {'n': '\n', 't': '\t', '"': '"', "'": "'", '\\': '\\'}

LANGUAGES = [('en', 'English'), ('fr', 'Français')]
IDENTITY = {'login': 'alice', 'fullname': 'Alice Martin', 'email': 'alice@example.org', 'role': 'student',
            'language': 'fr', 'anonymous': False, 'group': '', 'administrator': False}
RLN = '20261021153000@@@sre@dhcp.py@@@alice'
API_BASE = '/api/projects/a01/20261021153000%40%40%40sre%40dhcp.py%40%40%40alice'
#: a sub-path of the site (``base_path`` of web.toml) for the pages rendered under one
BASE_PATH = '/my-sre-server'
BASE_PATH_MODULE = 'base_path.js'
#: the one module that turns the markup of a pool host into nodes, and its rules (no DOM in them)
LAB_HTML_MODULES = ('lab_html.js', 'lab_html_model.js')
# an attribute the browser follows, with its value (not a data-action="...")
URL_ATTRIBUTE = re.compile(r"""(?<![\w-])(href|src|action)=(["'])(.*?)\2""")


def environment() -> jinja2.Environment:
    return jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=True)


def context(**extra) -> dict:
    """The context of every page (``routes.Routes._page_context``) with the identity callable."""
    base = {'_': lambda text: text, 'identity': IDENTITY, 'auth_mode': 'anonymous', 'languages': LANGUAGES,
            'language': 'fr', 'instructor': False, 'administrator': False, 'groups': False, 'group_sources': False,
            'webconf': False, 'webconf_private': False, 'logout_url': '',
            'site': {'name': '', 'url': '', 'logo_url': ''}, 'base_path': '',
            'theme': 'light', 'theme_media': 'not all'}
    base.update(extra)
    return base


def render(name: str, **extra) -> str:
    return environment().get_template(name).render(context(**extra))


def every_page(**extra) -> list:
    """Every page of the site rendered once (the project page as its owner's and as a
    spectator's), *extra* added to the context of each."""
    def page(name, **own):
        return render(name, **{**own, **extra})

    return [page('login.html', identity=None), page('projects.html'), page('open.html', instructor=True),
            page('project.html', host='a01', rln=RLN, api_base=API_BASE), page('watch.html', instructor=True),
            page('users.html', instructor=True, users_directory=True, users_sessions=True, users_archives=True),
            page('pool.html', instructor=True),
            page('history.html', instructor=True, administrator=True, history_database=True, events=('login',)),
            page('archives.html', instructor=True, archives_database=True),
            page('groups.html', instructor=True, groups_directory=True, groups_database=True),
            page('saves.html', instructor=True, saves=True),
            page('exams.html', instructor=True, exams_database=True, exams_available=True,
                 exam_defaults={'lead': 10, 'pre_start': 5, 'eval_interval': 60}),
            page('project.html', host='a01', rln=RLN, api_base=API_BASE, presentation={'id': 'x', 'presenter': 'P'}),
            page('webconf_left.html', webconf_id='r1')]


def static_references(html: str) -> list:
    return sorted(set(STATIC_REFERENCE.findall(html)))


def template_names() -> list:
    """The pages (and base.html, which they extend)."""
    return sorted(p.name for p in TEMPLATES.glob('*.html') if not p.name.startswith('_'))


def partial_names() -> list:
    """The pieces the pages include (``_<name>.html``): no page of their own."""
    return sorted(p.name for p in TEMPLATES.glob('_*.html'))


def js_modules() -> list:
    return sorted(JS.rglob('*.js'))


def parse_po(path: Path) -> dict:
    """``{msgid: msgstr}`` of a .po file (the multi-line strings joined, the escapes decoded)."""
    entries = {}
    msgid = msgstr = None
    current = None

    def decode(text: str) -> str:
        return PO_ESCAPE.sub(lambda m: PO_ESCAPES.get(m.group(1), m.group(1)), text)

    def flush():
        if msgid is not None:
            entries[msgid] = msgstr or ''

    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('msgid '):
            flush()
            msgid, msgstr, current = decode(line[6:].strip()[1:-1]), None, 'id'
        elif line.startswith('msgstr '):
            msgstr, current = decode(line[7:].strip()[1:-1]), 'str'
        elif line.startswith('"'):
            piece = decode(line[1:-1])
            if current == 'id':
                msgid += piece
            elif current == 'str':
                msgstr += piece
    flush()
    return entries


# ---------------------------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------------------------

class TestTemplates:
    def test_the_pages_exist(self):
        assert {'base.html', 'login.html', 'projects.html', 'open.html', 'project.html', 'watch.html',
                'pool.html', 'history.html', 'archives.html', 'groups.html', 'exams.html',
                'webconf_left.html'} <= set(template_names())

    def test_pages_in_german(self):
        """The login and projects pages rendered with the German catalog of the portal."""
        from sreweb.i18n import translator
        german = {'_': translator('de', [ROOT / 'locale']), 'language': 'de',
                  'languages': LANGUAGES + [('de', 'Deutsch')]}
        html = render('login.html', identity=None, auth_mode='ldap', error='password', **german)
        assert '<html lang="de"' in html and 'Anmelden - SRE' in html
        assert 'Falscher Benutzername oder falsches Passwort.' in html and 'Passwort' in html
        assert 'Deutsch' in html and 'Sign in' not in html
        html = render('projects.html', **german)
        assert 'Laufende Projekte' in html and 'Ein Labor öffnen' in html and 'Abmelden' in html

    @pytest.mark.parametrize('auth_mode', ['anonymous', 'ldap', 'proxy'])
    def test_login_page(self, auth_mode):
        html = render('login.html', identity=None, auth_mode=auth_mode, error='password')
        assert 'Wrong login or password.' in html
        if auth_mode == 'proxy':
            # the reverse proxy authenticates: no form, a message (the page is only seen on a misconfiguration)
            assert 'action="/login"' not in html and 'name="language"' not in html
            assert 'name="login"' not in html and 'display_name' not in html
            assert 'The web server passed no identity.' in html
        else:
            assert '<form method="post" action="/login">' in html
            assert 'name="language"' in html and 'value="fr" selected' in html
            if auth_mode == 'ldap':
                assert 'name="login"' in html and 'name="password"' in html and 'display_name' not in html
            else:
                assert 'name="display_name"' in html and 'name="password"' not in html
        # no session: the language links, no logout form
        assert 'action="/logout"' not in html and 'href="?lang=en"' in html
        assert '<script' not in html.split('<main')[0]   # the page works without JavaScript

    def test_logout_button(self):
        # proxy mode: the button only appears with a logout_url (the logout location or handler of the proxy)
        assert 'action="/logout"' in render('projects.html')
        assert 'action="/logout"' not in render('projects.html', auth_mode='proxy')
        assert 'action="/logout"' in render('projects.html', auth_mode='proxy', logout_url='/apache-logout')

    def test_logout_dialog(self):
        # the Logout button asks about the running projects (logout.js): the dialog goes with the form
        ids = ('id="logout-dialog"', 'id="logout-projects"', 'id="logout-cancel"', 'id="logout-keep"',
               'id="logout-close"')
        html = render('projects.html')
        assert all(i in html for i in ids) and 'closing in progress...' in html
        for html in (render('login.html', identity=None), render('projects.html', auth_mode='proxy')):
            assert not any(i in html for i in ids)
        assert 'id="logout-dialog"' in render('projects.html', auth_mode='proxy', logout_url='/apache-logout')

    def test_institution_next_to_the_brand(self):
        """[site] of web.toml: the institution's logo and name right after the SRE brand, on
        every page (the login page too), linked when a url is given."""
        site = {'name': 'IUT <Démo>', 'url': 'https://www.example.org/', 'logo_url': '/site/logo'}
        html = render('projects.html', site=site)
        assert html.index('class="brand"') < html.index('class="institution"') < html.index('class="topbar-nav"')
        assert 'href="https://www.example.org/"' in html and 'src="/site/logo"' in html
        assert 'IUT &lt;Démo&gt;' in html and 'IUT <Démo>' not in html
        html = render('login.html', identity=None, site=site)
        assert 'class="institution"' in html and 'src="/site/logo"' in html
        # the name alone, without link; the logo alone
        html = render('projects.html', site={'name': 'Demo', 'url': '', 'logo_url': ''})
        assert '<a class="institution">' in html and '<span>Demo</span>' in html and 'src="/site/logo"' not in html
        html = render('projects.html', site={'name': '', 'url': '', 'logo_url': '/site/logo'})
        assert 'src="/site/logo" alt=""' in html and '<span>' not in html.split('class="institution"')[1].split('</a>')[0]
        # nothing configured: no block at all
        assert 'institution' not in render('projects.html')

    def test_login_error_is_a_code_never_a_text(self):
        """The page shows its own message for a LOGIN_ERRORS code; a text in the URL (a phishing
        link ``?error=Your+account+is+locked…``, second Low finding of the security review) shows
        nothing, not even escaped."""
        html = render('login.html', identity=None, auth_mode='ldap', error='<script>alert(1)</script>')
        assert 'alert(1)' not in html and '&lt;script&gt;' not in html and 'class="error"' not in html
        html = render('login.html', identity=None, auth_mode='ldap', error='Your account is locked, call 0800')
        assert 'account is locked' not in html and 'class="error"' not in html
        for code, text in (('password', 'Wrong login or password.'),
                           ('rate_limited', 'Too many sign-in attempts: try again in a minute.'),
                           ('directory', 'The directory does not answer.')):
            html = render('login.html', identity=None, auth_mode='ldap', error=code)
            assert text in html and html.count('class="error"') == 1, code

    def test_projects_page(self):
        html = render('projects.html')
        assert 'Running projects' in html and 'href="/open"' in html
        assert 'id="projects"' in html and 'restore' not in html.lower()
        assert '/static/js/projects.js' in html
        # the logo of the empty page, hidden until the first answer of /api/projects
        assert '<div id="no-project" class="empty-logo" hidden>' in html
        assert '<img class="logo-light" src="/static/img/sysreseval.svg"' in html
        assert 'Alice Martin' in html and 'action="/logout"' in html
        assert '<html lang="fr" data-theme="light">' in html
        # the exam: the note above the cards and the progress of the automatic starts (projects.js)
        assert '<p id="exam-note" class="exam-note muted" hidden>' in html
        assert '<div id="exam-progress" class="progress-box" hidden>' in html

    def test_open_page(self):
        html = render('open.html')
        assert 'id="labs"' in html and 'id="start-button"' in html and '/static/js/open.js' in html
        # the README of the directory being browsed: under the tree, above the Start row, hidden at first
        assert '<div id="lab-readme" class="lab-readme content" hidden></div>' in html
        assert html.index('id="labs"') < html.index('id="lab-readme"') < html.index('id="start-button"')
        assert 'name="mode"' not in html and 'href="/watch"' not in html and 'id="host"' not in html
        assert 'id="engine"' not in html and 'ngine' not in html       # a student is told nothing of the engines
        assert 'href="/pool"' not in html
        # a student has nothing of the lab costs: neither button, no note
        assert 'costs-toggle' not in html and 'lab-costs' not in html and 'Lab costs' not in html
        assert 'costs-table' not in html and 'Costs table' not in html
        # the Details button of every user, a toggle of the toolbar: not pressed, and hidden
        # until the script finds in the list a lab that tells its languages or whose projects
        # can be saved (and reads how the user left it); the Languages button it was is gone
        details = (r'<button type="button" id="details-toggle" class="toggle" aria-pressed="false" '
                   r'title="[^"]*languages[^"]*saved and restored[^"]*" hidden>Details</button>')
        assert re.search(details, html)
        assert html.index('<h1>') < html.index('id="details-toggle"') < html.index('Back to the projects')
        assert 'languages-toggle' not in html and '>Languages<' not in html
        # the instructor's extras: the project mode radios (standard, instructor mode, debug mode) and
        # the Host select of the Open page, the Watch and Pool links of every page
        html = render('open.html', instructor=True)
        assert 'id="mode-standard" value="standard" checked' in html and 'id="mode-instructor"' in html
        assert 'id="mode-debug"' in html and 'Instructor mode' in html and 'Debug mode' in html
        assert 'href="/watch"' in html
        assert 'id="host"' in html and 'Automatic placement' in html and 'id="host-option" hidden' in html
        assert 'href="/pool"' in html
        # ... and the Engine select next to it, hidden until the script finds two engines in the pool
        assert 'id="engine-option" hidden' in html and '<select id="engine"><option value="">Automatic</option>' in html
        assert html.index('id="host-option"') < html.index('id="engine-option"') < html.index('id="progress"')
        # ... and the two buttons of the lab costs in the toolbar: Lab costs, a toggle not pressed
        # (the columns beside the labs, with the note hidden above the tree), and next to it Costs
        # table… (the dialog of every lab the pool heard of).  The titles of the columns and the
        # dialog are built by the scripts (lab_costs.js, lab_costs_dialog.js): none in the page
        assert re.search(r'<button type="button" id="costs-toggle" class="toggle" aria-pressed="false" '
                         r'title="[^"]+">Lab costs</button>', html)
        assert re.search(r'<button type="button" id="costs-table" title="[^"]+">Costs table…</button>', html)
        assert html.index('<h1>') < html.index('id="costs-toggle"') < html.index('id="costs-table"') \
            < html.index('Back to the projects')
        # ... after the Details button they have like everybody
        assert re.search(details, html) and html.index('id="details-toggle"') < html.index('id="costs-toggle"')
        assert '<p id="lab-costs-note" class="lab-costs-note muted" hidden></p>' in html
        assert html.index('id="lab-costs-note"') < html.index('id="labs"')
        assert 'lab-costs-head' not in html and 'lab-costs-table' not in html and 'Measured projects' not in html
        html = render('projects.html', instructor=True)
        assert 'href="/watch"' in html and 'href="/pool"' in html and 'href="/history"' not in html
        assert 'href="/archives"' in html                  # the Archives link of every instructor
        assert 'href="/groups"' in html                    # the Groups link too, right after Watch
        assert 'href="/exams"' in html                     # and the Exams link, between Groups and Archives
        assert html.index('href="/watch"') < html.index('href="/groups"') < html.index('href="/exams"')
        assert html.index('href="/exams"') < html.index('href="/archives"')
        html = render('projects.html')
        assert 'href="/watch"' not in html and 'href="/pool"' not in html and 'href="/history"' not in html
        assert 'href="/archives"' not in html and 'href="/groups"' not in html and 'href="/exams"' not in html
        # the History link of the administrators (instructors)
        html = render('projects.html', instructor=True, administrator=True)
        assert 'href="/history"' in html and 'href="/watch"' in html

    def test_webconf_button_and_flags(self):
        """The Webconf button of the instructors, after the Pool link, when [bbb] is set; the
        body attributes every page carries for webconf.js and webconf_dialog.js; the page the
        BBB client lands on after Leave meeting."""
        html = render('projects.html', instructor=True, webconf=True)
        assert 'id="webconf-button"' in html and html.index('href="/pool"') < html.index('id="webconf-button"')
        assert 'data-webconf="true"' in html and 'data-fullname="Alice Martin"' in html and 'data-group-sources="false"' in html
        assert 'id="webconf-button"' not in render('projects.html', instructor=True)
        assert 'id="webconf-button"' not in render('projects.html', webconf=True)
        assert 'data-webconf="false"' in render('projects.html')
        assert 'data-group-sources="true"' in render('watch.html', instructor=True, group_sources=True)
        left = render('webconf_left.html', webconf_id='<r>', language='fr')
        assert '<html lang="fr" data-theme="light">' in left and 'data-webconf-id="&lt;r&gt;"' in left
        assert '/static/js/webconf_left.js' in left
        assert 'data-join-url="/api/webconfs/&lt;r&gt;/join"' in left and 'id="webconf-rejoin"' in left
        assert 'You have left the conference.' in left

    def test_watch_page(self):
        html = render('watch.html', instructor=True)
        assert 'id="watch"' in html and 'id="watch-filter"' in html and 'id="watch-count"' in html
        assert '/static/js/watch.js' in html and 'href="/watch"' in html
        for key in ('host', 'owner', 'fullname', 'group', 'title', 'started_at', 'last_action', 'last_eval', 'grade', 'mark',
                    'errors', 'auto_eval_count', 'terminals', 'clients', 'managed', 'engine'):
            assert f'data-sort="{key}"' in html, key
        assert 'data-sort="fullname">Name</th>' in html and 'colspan="19"' in html   # the full name as a column
        # the selection: a checkbox column first, the one of the header for the rows shown, and
        # the bar acting on it; without the shared projects on the site (here) the bar only
        # closes, and the Sharing column, between the clients and the mode, is hidden
        assert html.index('<th class="select"><input type="checkbox" id="watch-select-all"') < html.index('data-sort="host"')
        bar = html.split('<div id="watch-selection" class="selection-bar">')[1].split('</div>')[0]
        assert re.findall(r'data-action="([\w-]+)"', bar) == ['close'] and 'id="watch-selected"' in bar
        assert 'class="danger">Close projects…</button>' in bar and bar.count(' disabled') == 1
        assert html.index('data-sort="clients"') < html.index('data-sort="sharing"') < html.index('data-sort="managed"')
        assert 'data-sharing="false"' in html and re.search(r'data-sort="sharing" title="[^"]+" hidden>Sharing</th>', html)
        shared = render('watch.html', instructor=True, sharing=True)
        bar = shared.split('<div id="watch-selection" class="selection-bar">')[1].split('</div>')[0]
        assert re.findall(r'data-action="([\w-]+)"', bar) == ['allowed', 'forbidden', 'default', 'close']
        assert bar.count(' disabled') == 4                       # nothing is selected at first
        assert 'data-sharing="true"' in shared and re.search(r'data-sort="sharing" title="[^"]+">Sharing</th>', shared)
        # the clients of the owner on the project, between the terminals and the mode
        assert html.index('data-sort="terminals"') < html.index('data-sort="clients"') < html.index('data-sort="managed"')
        assert 'their browsers showing its page, and their local GUI on the host">Clients</th>' in html
        # the container engine of the project, after the mode and before the actions
        assert html.index('data-sort="managed"') < html.index('data-sort="engine"') < html.index('>Actions</th>')
        assert 'data-sort="engine" title="The container engine that runs the project">Engine</th>' in html
        # the two views (Projects first and pressed: the page lands on it), the buttons of the History page
        assert 'id="watch-title">All running projects</h1>' in html and '<div class="history-views">' in html
        assert 'data-view="projects" aria-pressed="true">Projects<' in html
        assert 'data-view="clients" aria-pressed="false">Clients<' in html
        assert html.index('data-view="projects"') < html.index('data-view="clients"') < html.index('id="watch-filter"')
        projects, clients = html.split('<div id="watch-clients" class="watch-clients" hidden>')
        assert '<div id="watch-projects">' in projects and 'id="watch"' in projects and 'watch-legend' in projects
        local, web = clients.split('<table id="watch-web"')
        # the users in the Qt GUI of a pool host: one row per user and host
        assert '<h2>Local GUI <span id="watch-local-count" class="muted"></span></h2>' in local
        assert '<table id="watch-local" class="grid watch clients striped">' in local and 'colspan="5"' in local
        assert [key for key in re.findall(r'data-sort="(\w+)"', local)] == ['host', 'login', 'fullname', 'group', 'since']
        assert 'title="When the local GUI was started">Started</th>' in local
        # the browsers connected to the portal: one row per browser, the address for the administrators only
        assert '<h2>Web portal <span id="watch-web-count" class="muted"></span></h2>' in local
        assert web.startswith(' class="grid watch clients striped" data-addresses="false">') and 'colspan="9"' in web
        # every other row of the three tables lightly tinted: a class a table opts in with (the
        # Pool and History pages too; not every `grid watch` table), a layer over the colour of
        # the row.  The colours of the rows and cells of these tables are background-color: the
        # shorthand would reset the layer wherever its rule is the more specific one
        assert '<table id="watch" class="grid watch striped" ' in projects
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert re.search(r'--stripe:\s*rgba\(', css)
        assert re.search(r'table\.grid\.striped tbody tr:nth-child\(even\) td\s*\{[^{}]*background-image:[^{}]*var\(--stripe\)', css)
        assert not re.search(r'table\.grid\.watch[^{]*nth-child', css)
        coloured = re.findall(r'^table\.grid[^{}]*(?:tr\.row-(?:errors|stale|open)|tr\.selected|\.pool td\.state\.\w+)[^{}]*'
                              r'\{([^{}]*)\}', css, re.M)
        assert len(coloured) == 8, coloured
        for body in coloured:
            assert 'background-color: var(--' in body and 'background:' not in body, body
        assert [key for key in re.findall(r'data-sort="(\w+)"', web)] == [
            'login', 'fullname', 'group', 'role', 'browser', 'system', 'addr', 'since', 'pages']
        assert '<th class="sortable" data-sort="addr" hidden>Address</th>' in web
        assert '>Browser</th>' in web and '>System</th>' in web and '>Connected since</th>' in web and '>Pages</th>' in web
        administrator = render('watch.html', instructor=True, administrator=True)
        assert 'data-addresses="true">' in administrator
        assert '<th class="sortable" data-sort="addr">Address</th>' in administrator
        # the last action of the owner, between the start and the last evaluation
        assert html.index('data-sort="started_at"') < html.index('data-sort="last_action"') < html.index('data-sort="last_eval"')
        assert 'a key, a click or a scroll on its page, an answer, an evaluation">Last action</th>' in html
        assert 'data-sort="auto_eval_count" title="The number of self-evaluations the student has run">Self-evaluations</th>' in html
        assert 'click a row for its last evaluation, a lab for the summary of the lab</span>' in html   # the dialogs
        assert 'a group for that summary' not in html
        assert 'data-login="alice"' in html
        # the group column and select exist, hidden without a configured group source: the column
        # needs a department source (groups), the select any source (group_sources: the custom
        # groups of the database, the directory groups)
        assert 'data-groups="false" data-group-sources="false"' in html and 'data-sort="group" hidden>' in html
        assert 'id="watch-group"' in html and 'data-kind="all"' in html and 'data-kind="none"' in html
        assert 'class="watch-group" title="Group" hidden>' in html
        shown = render('watch.html', instructor=True, groups=True, group_sources=True)
        assert 'data-groups="true" data-group-sources="true"' in shown and 'data-sort="group">' in shown
        assert 'a lab for the summary of the lab, a group for that summary restricted to the group</span>' in shown
        assert 'class="watch-group" title="Group">' in shown
        assert 'data-sort="group" hidden' not in shown and 'title="Group" hidden' not in shown
        select_only = render('watch.html', instructor=True, group_sources=True)
        assert 'class="watch-group" title="Group">' in select_only and 'data-sort="group" hidden>' in select_only

    def test_archives_page(self):
        """The Archives page of the instructors: the filters, the table (the Group column hidden
        unless a group source is configured), the pager, the summary container, the notice
        without a database."""
        html = render('archives.html', instructor=True, archives_database=False)
        assert 'id="archives"' in html and 'id="archives-filters"' in html and 'id="archives-count"' in html
        assert '/static/js/archives.js' in html and 'href="/archives"' in html and 'data-login="alice"' in html
        for name in ('student', 'group', 'lab', 'host', 'since', 'until', 'exam', 'show', 'limit'):
            assert f'name="{name}"' in html, name
        assert '<option value="project">The last evaluation of each project</option>' in html
        assert '<option value="student">The last evaluation of each student</option>' in html
        assert 'list="archives-labs"' in html and '<datalist id="archives-labs">' in html
        assert 'class="grid watch archives" data-database="false" data-files="false" data-groups="false"' in html
        assert 'id="archives-older"' in html and 'id="archives-newer"' in html and 'id="archives-reset"' in html
        assert 'data-view="evaluations" aria-pressed="true"' in html and 'data-view="summary" aria-pressed="false"' in html
        assert '<div id="archives-summary" class="archives-summary" hidden>' in html
        # (the Grade without hints and Hints headers are there hidden: the page shows each when a
        # row has the value)
        assert len(re.findall(r'<th[ >]', html)) == 15 and 'colspan="13"' in html
        assert '<th hidden>Group</th>' in html and '<label hidden>Group' in html
        assert 'id="archives-notice" class="muted">' in html and 'not stored in a database' in html
        # the selection and its reports: the checkbox column, the bar (hidden without a database)
        # with the three downloads and the options
        assert '<th class="select"><input type="checkbox" id="archives-select-all"' in html
        assert '<div id="archives-selection" class="selection-bar" hidden>' in html and 'id="archives-selected"' in html
        assert 'data-report="sheet" disabled' in html and 'data-report="outline" disabled' in html
        assert 'data-report="summary" disabled' in html and '>Summary spreadsheet</button>' in html
        assert '<details class="report-options">' in html
        for name, checked in (('all_evaluations', True), ('separate_instances', False), ('bonus_in_prefix', False),
                              ('timeline', True), ('remaining_time', False), ('parts', True)):
            assert f'<input type="checkbox" name="{name}"' + (' checked>' if checked else '>') in html, name
        with_db = render('archives.html', instructor=True, archives_database=True, groups=True)
        assert 'data-database="true" data-files="false" data-groups="true"' in with_db
        assert 'id="archives-notice" class="muted" hidden>' in with_db
        assert '<th>Group</th>' in with_db and '<label>Group' in with_db and 'not stored in a database' not in with_db
        assert '<div id="archives-selection" class="selection-bar">' in with_db
        # the portal has the archive files ([archives] directory): the dialogs offer their content
        with_files = render('archives.html', instructor=True, archives_database=True, archive_files=True)
        assert 'data-database="true" data-files="true"' in with_files

    def test_archives_reports_script(self):
        """archives.js posts the selection to the report route and saves the answer as a file."""
        source = (ROOT / 'web' / 'static' / 'js' / 'archives.js').read_text(encoding='utf-8')
        assert "api.fetchRaw('POST', '/api/archives/report'" in source and 'saveBlob(await response.blob()' in source
        assert "no_timeline: !ticked('timeline')" in source and "no_parts: !ticked('parts')" in source
        assert "event.target.closest('td.link, td.select')" in source and "summary: 'summary.ods'" in source
        saving = (ROOT / 'web' / 'static' / 'js' / 'download.js').read_text(encoding='utf-8')
        assert 'URL.createObjectURL(blob)' in saving and 'Content-Disposition' in saving

    def test_archive_file_script(self):
        """The dialog of an archive file: opened from the dialog of an evaluation when the page
        says the portal has the files, it reads the file of the row and downloads through the
        API helper (an error is then shown in the dialog, not a page of JSON)."""
        page = (ROOT / 'web' / 'static' / 'js' / 'archives.js').read_text(encoding='utf-8')
        assert "createArchiveDialog({files: table.dataset.files === 'true'})" in page
        detail = (ROOT / 'web' / 'static' / 'js' / 'archive_detail.js').read_text(encoding='utf-8')
        assert "createArchiveDialog({files = false} = {})" in detail and "_('Archive file…')" in detail
        assert 'fileDialog ? el(' in detail      # no button without the files
        dialog = (ROOT / 'web' / 'static' / 'js' / 'archive_file.js').read_text(encoding='utf-8')
        assert "`/api/archives/${encodeURIComponent(row.id)}/file${suffix || ''}`" in dialog
        assert "fileUrl(row, '/raw')" in dialog and "api.withQuery(fileUrl(c.row, '/saved'), {name: file.name})" in dialog
        assert "api.fetchRaw('GET', url)" in dialog and 'saveBlob(await response.blob(), name, c.dialog)' in dialog
        for tab in ('tests', 'answers', 'data', 'errors', 'grades', 'files'):
            assert f"'{tab}'" in dialog, tab

    def test_history_page(self):
        events = ('denied', 'login', 'start')
        html = render('history.html', instructor=True, administrator=True, history_database=False, events=events)
        assert 'id="history"' in html and 'id="history-filters"' in html and 'id="history-count"' in html
        assert '/static/js/history.js' in html and 'href="/history"' in html and 'data-login="alice"' in html
        for name in ('login', 'addr', 'group', 'event', 'host', 'rln', 'lab', 'since', 'until', 'limit'):
            assert f'name="{name}"' in html, name
        assert '<option value="start">start</option>' in html and '<option value="">All events</option>' in html
        # the Group select: every view, hidden with its label unless a source of user groups is
        # configured (the Watch page's rule), the "All groups" entry alone (the script adds the kinds)
        assert 'class="history-filters" data-group-sources="false"' in html
        assert '<label hidden>Group\n    <select name="group" id="history-group"' in html
        assert html.count('<option value="">All groups</option>') == 1
        with_sources = render('history.html', instructor=True, administrator=True, history_database=False, events=events,
                              group_sources=True)
        assert 'data-group-sources="true"' in with_sources and '<label hidden>' not in with_sources
        assert '<label>Group\n    <select name="group" id="history-group"' in with_sources
        assert 'type="datetime-local"' in html and 'class="grid watch history striped"' in html
        assert 'id="history-older"' in html and 'id="history-newer"' in html and 'id="history-reset"' in html
        # two tables: the events (shown, ten columns, every one a sortable header: table_sort.js
        # sorts the rows shown) and the sessions (hidden until chosen, eleven columns: ten sortable,
        # the Group one hidden unless a group source is configured, like the Watch page's, and the
        # Events link column), then the container of the statistics view
        events_table, rest = html.split('<table id="history-sessions"')
        sessions_table, statistics = rest.split('<div id="history-statistics"')
        assert 'id="history"' in events_table and 'class="grid watch history striped" data-database' in events_table
        assert events_table.count('<th class="sortable" data-sort="') == 10 and events_table.count('<th>') == 0
        assert events_table.count('colspan="10"') == 1
        for key, column in (('ts', 'Time'), ('event', 'Event'), ('login', 'Login'), ('addr', 'Address'), ('host', 'Host'),
                            ('rln', 'Project'), ('lab', 'Lab'), ('status', 'Status'), ('duration', 'Duration'),
                            ('details', 'Details')):
            assert f'<th class="sortable" data-sort="{key}">{column}</th>' in events_table, key
        assert sessions_table.startswith(' class="grid watch history sessions striped" data-groups="false" hidden>')
        assert sessions_table.count('<th class="sortable" data-sort="') == 10 and sessions_table.count('colspan="11"') == 1
        assert sessions_table.count('<th>') == 1 and '<th>Events</th>' in sessions_table
        assert '<th class="sortable" data-sort="group" hidden>Group</th>' in sessions_table
        for key, column in (('login', 'Login'), ('name', 'Name'), ('addr', 'Address'), ('start', 'Start time'),
                            ('end', 'End time'), ('duration', 'Duration'), ('requests', 'Requests'),
                            ('projects', 'Projects'), ('reason', 'Closed by')):
            assert f'<th class="sortable" data-sort="{key}">{column}</th>' in sessions_table, key
        assert sessions_table.index('>Name</th>') < sessions_table.index('Group') < sessions_table.index('>Address</th>')
        with_groups = render('history.html', instructor=True, administrator=True, history_database=False, events=events,
                             groups=True)
        with_groups_sessions = with_groups.split('<table id="history-sessions"')[1].split('<div id="history-statistics"')[0]
        assert with_groups_sessions.startswith(' class="grid watch history sessions striped" data-groups="true" hidden>')
        assert '<th class="sortable" data-sort="group">Group</th>' in with_groups_sessions
        assert ' hidden>Group</th>' not in with_groups
        # the view switch (Sessions first and pressed: the page opens on it), the filters of the
        # events view alone and the row count of the list views alone
        assert 'data-view="sessions" aria-pressed="true">Sessions<' in html
        assert 'data-view="events" aria-pressed="false">Events<' in html
        assert 'data-view="statistics" aria-pressed="false">Statistics<' in html
        assert html.index('data-view="sessions"') < html.index('data-view="events"') < html.index('data-view="statistics"')
        assert html.count('<label class="events-only">') == 4 and html.count('<label class="rows-only">') == 1
        assert 'For a session: the time it was closed' in html
        # the statistics view: hidden until chosen, the totals, the groups (hidden unless a group
        # source is configured, like the Group column of the users), the users and labs sortable,
        # the distribution; the headers translated by the template, the cells filled by the script
        assert statistics.startswith(' class="history-stats" data-groups="false" hidden>')
        for table_id in ('stats-totals', 'stats-groups', 'stats-users', 'stats-labs', 'stats-distribution'):
            assert f'<table id="{table_id}"' in statistics, table_id
        for key in ('period', 'users', 'students', 'instructors', 'groups', 'sessions', 'addresses', 'time', 'average',
                    'median', 'longest', 'peak', 'projects_started', 'projects_used', 'evaluations', 'page_time'):
            assert f'<td data-key="{key}"></td>' in statistics, key
        assert '<tr hidden><th>Groups</th>' in statistics and '<h2 hidden>Groups</h2>' in statistics
        assert '<table id="stats-groups" class="grid watch history stats striped" hidden>' in statistics
        # every other row tinted in the lists (as on the Watch page); not in the totals, a key /
        # value table one row of which is hidden without groups
        for table_id in ('stats-users', 'stats-labs'):
            assert f'<table id="{table_id}" class="grid watch history stats striped">' in statistics, table_id
        assert '<table id="stats-distribution" class="grid stats striped">' in statistics
        assert '<table id="stats-totals" class="grid stats totals">' in statistics
        assert '<th class="sortable" data-sort="group" hidden>Group</th>' in statistics
        assert '<th class="sortable" data-sort="time">Connection time</th>' in statistics          # the users
        assert '<th class="sortable" data-sort="time">On the project pages</th>' in statistics     # the labs
        assert '<th>Connection time</th>' in statistics and '<th>Time</th>' not in statistics      # never "Time" (a date)
        assert statistics.count('<th class="sortable" data-sort="lab">Lab</th>') == 1
        assert statistics.count('<tbody></tbody>') == 4
        statistics_with_groups = with_groups.split('<div id="history-statistics"')[1]
        assert statistics_with_groups.startswith(' class="history-stats" data-groups="true" hidden>')
        assert '<table id="stats-groups" class="grid watch history stats striped">' in statistics_with_groups
        assert '<th class="sortable" data-sort="group">Group</th>' in statistics_with_groups
        assert '<tr><th>Groups</th>' in statistics_with_groups and '<h2>Groups</h2>' in statistics_with_groups
        assert '<tr hidden>' not in statistics_with_groups and '<h2 hidden>' not in statistics_with_groups
        # without a database: the notice says what to configure, the table has nothing to show
        assert 'data-database="false"' in html and 'id="history-notice" class="muted">' in html
        assert 'not stored in a database' in html and 'access_log.database' in html
        with_db = render('history.html', instructor=True, administrator=True, history_database=True, events=events)
        assert 'data-database="true"' in with_db and 'id="history-notice" class="muted" hidden>' in with_db
        assert 'not stored in a database' not in with_db

    def test_pool_page(self):
        html = render('pool.html', instructor=True)
        assert 'id="pool"' in html and 'id="pool-filter"' in html and 'id="pool-count"' in html
        assert 'id="pool-status"' in html and '/static/js/pool.js' in html and 'href="/pool"' in html
        for key in ('name', 'state', 'projects', 'terminals', 'load1', 'mem_available_mb', 'cpu_used', 'capacity',
                    'total_usable_capacity', 'occupied_by', 'uptime', 'priority', 'sre_version'):
            assert f'data-sort="{key}"' in html, key
        # the Free memory column, after the load, then the CPU one (the cores counted / usable)
        assert (html.index('data-sort="load1"') < html.index('data-sort="mem_available_mb"')
                < html.index('data-sort="cpu_used"') < html.index('data-sort="occupied_by"'))
        assert 'data-login="alice"' in html and 'class="grid watch pool striped"' in html
        # the selection: the header checkbox, the bar of bulk buttons, one more column
        assert 'id="pool-select-all"' in html and 'id="pool-selection"' in html and 'id="pool-selected"' in html
        for action in ('enable', 'disable', 'wake', 'drain', 'poweroff', 'preload', 'prune-images', 'priority',
                       'usable-capacity', 'allow-local-drain', 'forbid-local-drain'):
            assert f'data-action="{action}"' in html, action
        # the Priority column (group:order, the lowest is used first), before the flags
        assert html.index('data-sort="uptime"') < html.index('data-sort="priority"') < html.index('data-sort="sre_version"')
        assert 'title="group:order: the lowest group is used first, then the lowest order"' in html
        assert 'colspan="20"' in html and len(re.findall(r'<th[ >]', html)) == 20
        # the container engines of each host, after the version of its agent, then whether its
        # projects get a virtual desktop, then what the cables of a lab need with its engines
        assert (html.index('data-sort="sre_version"') < html.index('data-sort="engines"')
                < html.index('data-sort="x11"') < html.index('data-sort="network"') < html.index('>Last error</th>'))
        assert '>Engines</th>' in html and '>X11</th>' in html and '>Network</th>' in html
        assert 'title="What the cables of a lab need with each engine of the host, else they are hubs: ' in html
        assert 'Host name: one or several words' in html
        # the costs of the labs are no longer listed here: the Costs table… button of the Open page
        assert 'pool-costs' not in html and 'Lab costs' not in html and html.count('<table') == 1
        assert 'lab_costs' not in (JS / 'pool.js').read_text(encoding='utf-8')
        # the capacity of the whole host, then the share of it its projects may fill (its value opens a
        # dialog, Usable capacity… of the bar sets the selected hosts): two columns after the CPU one,
        # and no flag; Reset to initial settings puts the priorities and the shares back
        assert (html.index('data-sort="cpu_used"') < html.index('data-sort="capacity"')
                < html.index('data-sort="total_usable_capacity"') < html.index('data-sort="occupied_by"'))
        assert '>Capacity</th>' in html and '>Usable capacity</th>' in html
        assert '<button type="button" id="pool-reset" disabled>Reset to initial settings</button>' in html
        pool_js = (JS / 'pool.js').read_text(encoding='utf-8')
        assert 'capacity {percent}%' not in pool_js and "'/api/pool/reset-settings'" in pool_js
        # Group priority…: the hosts associated with users and user groups, a button of the toolbar
        # before the reset; its dialog and its form are built by pool_groups.js (nothing in the page)
        assert '<button type="button" id="pool-groups" title="Hosts associated with users and user groups: ' \
               'their projects go to these hosts first">Group priority…</button>' in html
        # how many there are: a bold line under the summary of the pool, filled by pool.js
        assert '<p id="pool-group-count" class="pool-group-count" hidden></p>' in html
        assert html.index('id="pool-status"') < html.index('id="pool-group-count"') < html.index('id="pool-selection"')
        assert html.index('id="pool-count"') < html.index('id="pool-groups"') < html.index('id="pool-reset"')
        assert 'pool-group' not in html.replace('id="pool-groups"', '').replace(       # no dialog of it in the page
            '<p id="pool-group-count" class="pool-group-count" hidden></p>', '')
        assert "from './pool_groups.js'" in pool_js and "'/api/pool/group-priorities'" in pool_js
        dialog = (JS / 'pool_groups.js').read_text(encoding='utf-8')
        assert "from './pool_groups_model.js'" in dialog and 'window.confirm(' not in dialog
        # the pieces of the exam form and of the Groups page, not copies of them
        for piece in ('fillGroupsSelect', 'renderHostChoices', 'hostsText', 'createLoginPicker'):
            assert re.search(rf'import \{{[^}}]*\b{piece}\b[^}}]*\}} from', dialog), piece
        # the Open page says a reserved host in its Host select, with the wording of the model
        assert "import {hostDetail} from './pool_groups_model.js'" in (JS / 'open.js').read_text(encoding='utf-8')

    def test_project_page(self):
        html = render('project.html', host='a01', rln=RLN, api_base=API_BASE, instructor=True)
        assert f'data-api-base="{API_BASE}"' in html
        assert 'data-rln="20261021153000@@@sre@dhcp.py@@@alice"' in html
        assert 'data-instructor="true"' in html
        assert 'id="tabbar"' in html and 'id="panes"' in html and 'id="closed-banner"' in html
        for control in ('instructor-toggle', 'wrap-toggle', 'font-minus', 'font-plus', 'schema-pdf-link',
                        'close-project'):
            assert f'id="{control}"' in html
        assert f'href="{API_BASE}/schema.pdf"' in html and 'Export Schema to PDF' in html
        assert f'{API_BASE}/export' not in html and f'{API_BASE}/save' not in html   # not offered on the web
        assert '/static/vendor/xterm/xterm.js' in html and '/static/vendor/xterm/addon-fit.js' in html
        assert '/static/vendor/xterm/xterm.css' in html and '/static/js/project.js' in html
        assert 'Instructor mode' in html
        # an instructor may present the project; a student has no such control
        for control in ('present', 'presentation-bar', 'presentation-edit', 'presentation-stop'):
            assert f'id="{control}"' in html, control
        assert 'Stop presenting' in html and 'data-group-sources="false"' in html and 'data-presentation' not in html
        # an instructor may focus the student on the project (the button is shown by project.js on
        # a student's project only); every page has the label of a followed student
        assert 'id="focus-student" class="toggle" aria-pressed="false" hidden' in html and 'Focus student on project' in html
        assert 'id="focus-label" class="presenter-name" hidden' in html
        # an instructor a colleague follows or presents to is not kept on the project: the notice
        # bars of their pages (base.js), the way back; a student has none
        assert 'id="focus-notice" class="notice-bar focus" hidden><span class="text" data-text="Followed by {name}">' in html
        assert '<a class="button" href="/projects">Back to the project</a>' in html
        assert 'id="presentation-notice" class="notice-bar presentation" hidden>' in html
        assert 'data-text="{name} is presenting a project"' in html and '<button type="button">Watch the presentation</button>' in html
        assert 'id="leave-presentation"' not in html                       # the page of a spectator only
        student = render('project.html', host='a01', rln=RLN, api_base=API_BASE, instructor=False, group_sources=True)
        assert 'id="present"' not in student and 'id="presentation-bar"' not in student
        assert 'id="focus-student"' not in student and 'id="focus-label"' in student
        assert 'notice-bar' not in student and 'id="leave-presentation"' not in student
        assert 'data-group-sources="true"' in student and 'id="close-project" class="danger">' in student
        # the private conversations ([bbb] private_rooms): Talk privately, after the focus button, for an
        # instructor (shown by project.js on a student's project only); never for a student or a spectator
        assert 'id="talk-student"' not in html
        talking = render('project.html', host='a01', rln=RLN, api_base=API_BASE, instructor=True, webconf_private=True)
        assert 'id="talk-student" class="toggle" aria-pressed="false" hidden' in talking and 'Talk privately' in talking
        assert talking.index('id="focus-student"') < talking.index('id="talk-student"') < talking.index('id="present"')
        assert 'id="talk-student"' not in render('project.html', host='a01', rln=RLN, api_base=API_BASE, webconf_private=True)
        assert 'id="talk-student"' not in render('project.html', host='a01', rln=RLN, api_base=API_BASE, instructor=True,
                                                 webconf_private=True, presentation={'id': 'p1', 'presenter': 'Pr. Of'})

    def test_users_page(self):
        """The Users page of the instructors: the toolbar of the list (filter, group, show, role,
        Refresh), its table with the columns of what the site lacks hidden, then the view of one
        user (the bar, the card, the five tabs), hidden until a user is opened; the data
        attributes users.js reads."""
        html = render('users.html', instructor=True, users_directory=True, users_sessions=True, users_archives=True,
                      groups=True, group_sources=True, archive_files=True, sharing=True)
        for element in ('users-page', 'users-list', 'users-filter', 'users-group', 'users-show', 'users-role',
                        'users-refresh', 'users-count', 'users-notice', 'users', 'user-view', 'user-back',
                        'user-previous', 'user-next', 'user-position', 'user-card', 'user-tabs', 'user-panes'):
            assert html.count(f'id="{element}"') == 1, element
        assert ('<div id="users-page" data-administrator="false" data-groups="true" data-group-sources="true" '
                'data-directory="true" data-sessions="true" data-archives="true" data-files="true" data-sharing="true">'
                in html)
        heads = re.findall(r'<th class="sortable" data-sort="(\w+)"[^>]*?( hidden)?>([^<]*)</th>', html)
        assert heads == [('login', '', 'Login'), ('fullname', '', 'Name'), ('group', '', 'Group'), ('role', '', 'Role'),
                         ('connected', '', 'Connected'), ('projects', '', 'Projects'),
                         ('last_session', '', 'Last session'), ('labs', '', 'Labs'), ('last_eval', '', 'Last evaluation')]
        assert 'colspan="9"' in html and 'class="grid watch users striped"' in html
        assert re.findall(r'<option value="(\w*)"', html.split('id="users-show"')[1].split('</select>')[0]) == \
            ['seen', 'connected', 'all']
        assert re.findall(r'<option value="(\w*)"', html.split('id="users-role"')[1].split('</select>')[0]) == \
            ['', 'student', 'instructor']
        # the view of one user: hidden until the page opens one; the tabs in their order
        assert '<div id="user-view" class="user-view" hidden>' in html
        assert re.findall(r'role="tab" data-tab="(\w+)" aria-selected="(\w+)">([^<]+)<', html) == [
            ('overview', 'true', 'Overview'), ('projects', 'false', 'Projects'), ('evaluations', 'false', 'Evaluations'),
            ('connections', 'false', 'Connections'), ('groups', 'false', 'Groups and exams')]
        assert '<a href="/users" id="user-back" class="button"' in html
        assert 'id="user-previous" disabled' in html and 'id="user-next" disabled' in html
        assert html.count('<script') == 2 and '/static/js/users.js' in html
        # a site with neither table nor directory nor groups: their columns hidden, nobody but the
        # users seen to list, no group to choose
        bare = render('users.html', instructor=True, users_directory=False, users_sessions=False, users_archives=False)
        hidden = [key for key, flag, _ in re.findall(r'<th class="sortable" data-sort="(\w+)"[^>]*?( hidden)?>([^<]*)</th>',
                                                    bare) if flag]
        assert hidden == ['group', 'last_session', 'labs', 'last_eval']
        assert re.findall(r'<option value="(\w*)"', bare.split('id="users-show"')[1].split('</select>')[0]) == \
            ['seen', 'connected']
        assert '<select id="users-group" class="watch-group" title="Group" hidden>' in bare
        assert 'data-directory="false" data-sessions="false" data-archives="false" data-files="false"' in bare
        assert 'data-administrator="true"' in render('users.html', instructor=True, administrator=True)
        # under a sub-path
        sub = render('users.html', instructor=True, base_path='/sre')
        assert '<a href="/sre/users" id="user-back"' in sub and 'src="/sre/static/js/users.js"' in sub

    def test_the_users_link_of_the_instructors(self):
        html = render('watch.html', instructor=True)
        assert '<a href="/users" class="users-link">Users</a>' in html
        # right after Watch, before the other pages of the instructors
        assert html.index('class="watch-link"') < html.index('class="users-link"') < html.index('class="groups-link"')
        assert 'href="/sre/users"' in render('watch.html', instructor=True, base_path='/sre')
        for page in (render('projects.html'), render('open.html'), render('project.html', host='a01', rln=RLN,
                                                                          api_base=API_BASE)):
            assert 'users-link' not in page and '/users' not in page

    def test_the_modules_of_the_users_page(self):
        """What the modules of the page must keep: the view asks the portal for one login as the
        address names it, the Address columns are those of an administrator, the dialogs are the
        ones of the Watch and Archives pages, and nothing is changed from the page."""
        sources = {path.relative_to(JS).as_posix(): path.read_text(encoding='utf-8')
                   for path in [JS / 'users.js', JS / 'users_model.js', JS / 'user_view.js', *sorted((JS / 'user_tabs').glob('*.js'))]}
        assert sorted(sources) == ['user_tabs/common.js', 'user_tabs/connections.js', 'user_tabs/evaluations.js',
                                   'user_tabs/groups.js', 'user_tabs/overview.js', 'user_tabs/projects.js',
                                   'user_view.js', 'users.js', 'users_model.js']
        # read-only: no module of the page sends anything but GET requests
        for name, source in sources.items():
            assert not re.search(r'api\.(post|put|del|delete|patch)\(|method:', source), name
        # every Address column is hidden unless the page is an administrator's
        for name in ('user_tabs/overview.js', 'user_tabs/connections.js', 'user_tabs/groups.js'):
            assert "{text: _('Address'), hidden: !ctx.administrator}" in sources[name], name
            cells = re.findall(r"el\('td', \{hidden: !ctx\.administrator\}, [^)]*\)", sources[name])
            assert len(cells) == 1, name
        assert "hidden: !ctx.administrator," in sources['user_tabs/connections.js']       # the link to the events
        # the login goes into a path encoded, and the page takes it from the address only when it is one
        view = sources['user_view.js']
        assert 'encodeURIComponent(' in view and "user: isLogin(user) ? user : null," in sources['users_model.js']
        assert "import {createDetailDialog} from './watch_detail.js';" in view
        assert "import {createArchiveDialog} from './archive_detail.js';" in view
        # the Evaluations tab asks the archives for that login exactly, never by the prefix filter
        evaluations = sources['user_tabs/evaluations.js']
        assert "const query = {login: ctx.login(), show: showSelect.value || DEFAULT_SHOW, limit: String(LIMIT)};" in evaluations
        assert 'query.canonical_lab = state.lab;' in evaluations and 'student:' not in evaluations.replace(
            "{student: ctx.login(), show: 'all'}", '')

    def test_groups_page(self):
        """The Groups page of the instructors: the toolbar (filter, kind toggles, Refresh, New
        group), the hints of what is not configured, the table (the creator columns hidden without
        a database), the data attributes groups.js reads."""
        html = render('groups.html', instructor=True, groups_directory=False, groups_database=False)
        for element in ('groups', 'groups-filter', 'groups-kinds', 'groups-count', 'groups-refresh', 'groups-new',
                        'groups-hints', 'groups-notice', 'groups-status'):
            assert f'id="{element}"' in html, element
        for key in ('kind', 'name', 'members', 'created_by', 'created_at'):
            assert f'data-sort="{key}"' in html, key
        for kind in ('department', 'directory', 'custom'):
            assert f'data-kind="{kind}" aria-pressed="true"' in html, kind
        assert 'class="grid watch groups" data-directory="false" data-database="false"' in html
        assert len(re.findall(r'<th[ >]', html)) == 7 and 'colspan="7"' in html
        assert 'data-sort="created_by" hidden>' in html and 'data-sort="created_at" hidden>' in html
        assert 'id="groups-new" class="primary" hidden>' in html
        assert 'id="groups-hints" class="muted">' in html and '[auth.ldap]' in html and '[access_log.database]' in html
        assert 'id="groups-notice" class="muted" hidden>' in html and '/static/js/groups.js' in html
        assert 'href="/groups"' in html and 'href="/watch"' in html
        both = render('groups.html', instructor=True, groups_directory=True, groups_database=True)
        assert 'data-directory="true" data-database="true"' in both and 'id="groups-hints" class="muted" hidden>' in both
        assert 'id="groups-new" class="primary">' in both and 'data-sort="created_by">' in both
        assert 'data-sort="created_at">' in both and ' hidden>' not in both.split('<table')[1].split('</thead>')[0]
        directory_only = render('groups.html', instructor=True, groups_directory=True, groups_database=False)
        assert '[auth.ldap]' not in directory_only and '[access_log.database]' in directory_only
        assert 'id="groups-new" class="primary" hidden>' in directory_only

    def test_exams_page(self):
        """The Exams page of the instructors: the toolbar (filter, status toggles with the past
        exams hidden at first, New exam), the hints of what is missing, the table with the
        defaults exams.js reads, the detail section with its actions and the members table (the
        Group column hidden without a group source), the form dialog with every field."""
        defaults = {'lead': 10, 'pre_start': 5, 'eval_interval': 60, 'host_lead': 10, 'host_release': 15}
        html = render('exams.html', instructor=True, exams_database=True, exams_available=True, exam_defaults=defaults)
        for element in ('exams', 'exams-filter', 'exams-status', 'exams-count', 'exams-new', 'exams-hints', 'exams-notice',
                        'exam-detail', 'exam-detail-title', 'exam-detail-summary', 'exam-detail-close', 'exam-detail-notice',
                        'exam-actions', 'exam-start-now', 'exam-end-now', 'exam-select-group', 'exam-minutes',
                        'exam-extend-selected', 'exam-reduce-selected', 'exam-end-selected', 'exam-labs-selected',
                        'exam-close-projects', 'exam-place', 'exam-place-machine', 'exam-place-web',
                        'exam-edit', 'exam-delete', 'exam-members', 'exam-select-all',
                        'exam-machines-section', 'exam-machines', 'exam-select-all-machines',
                        'exam-form', 'exam-form-title', 'exam-form-fields', 'exam-title', 'exam-logins', 'exam-groups',
                        'exam-hosts', 'exam-host-lead', 'exam-host-release',
                        'exam-labs', 'exam-start-after', 'exam-end-before', 'exam-duration', 'exam-lead', 'exam-pre-start',
                        'exam-eval-interval', 'exam-record-sessions', 'exam-networks', 'exam-form-error', 'exam-form-cancel', 'exam-form-submit'):
            assert f'id="{element}"' in html, element
        # minutes for the selection alone: Select group… checks the members of a group
        assert 'exam-extend-all' not in html and 'exam-reduce-all' not in html and 'for all' not in html
        assert html.index('id="exam-end-now"') < html.index('id="exam-select-group"') < html.index('id="exam-minutes"')
        for status, pressed in (('scheduled', 'true'), ('running', 'true'), ('past', 'false')):
            assert f'data-status="{status}" aria-pressed="{pressed}"' in html, status
        for key in ('title', 'status', 'start', 'end', 'duration', 'members', 'machines', 'created_by'):
            assert f'data-sort="{key}"' in html, key
        assert ('class="grid watch exams" data-database="true" data-available="true" data-group-sources="false" '
                'data-lead="10" data-pre-start="5" data-eval-interval="60" data-host-lead="10" '
                'data-host-release="15"') in html
        table, rest = html.split('<section id="exam-detail"')
        assert len(re.findall(r'<th[ >]', table)) == 11 and 'colspan="11"' in table
        detail, form = rest.split('<dialog id="exam-form"')
        assert detail.startswith(' class="exam-detail" hidden>')
        # the members table, then the one of the machines of the exam (hidden until it has some)
        members, machines = detail.split('<div id="exam-machines-section"')
        assert len(re.findall(r'<th[ >]', members)) == 14 and 'colspan="14"' in members
        assert machines.startswith(' hidden>') and len(re.findall(r'<th[ >]', machines)) == 10
        assert 'class="grid watch members machines"' in machines
        assert 'data-sort="group" hidden>' in detail
        keys = ('login', 'fullname', 'group', 'connected', 'address', 'phase', 'started_at', 'end_at', 'allotted', 'elapsed',
                'extra_minutes')
        for key in keys:
            assert f'data-sort="{key}"' in detail, key
        # the time allotted and the time elapsed follow the end of the student's clock
        assert [members.index(f'data-sort="{key}"') for key in keys[-4:]] \
            == sorted(members.index(f'data-sort="{key}"') for key in keys[-4:])
        # the actions (Close among them), then the line of the exam in bold right over its members
        actions, line = members.split('<h2 class="exam-summary">')
        assert 'id="exam-actions"' in actions and 'id="exam-detail-close"' in actions
        assert line.startswith('<span id="exam-detail-title"></span><span id="exam-detail-summary"></span></h2>\n'
                               '  <table id="exam-members"')
        assert form.startswith(' class="modal exam">')
        assert 'type="datetime-local" id="exam-start-after"' in form and 'type="datetime-local" id="exam-end-before"' in form
        assert '<input type="checkbox" id="exam-record-sessions" name="record_sessions" checked>' in form
        assert 'id="exam-groups" name="groups" multiple' in form and '<textarea id="exam-networks"' in form
        assert 'id="exams-new" class="primary">' in html and 'id="exams-hints" class="muted" hidden>' in html
        assert '/static/js/exams.js' in html and 'href="/exams"' in html and 'data-login="alice"' in html
        # without a database, or with anonymous users: no New exam button, the hint says why
        no_db = render('exams.html', instructor=True, exams_database=False, exams_available=True, exam_defaults=defaults)
        assert 'id="exams-new" class="primary" hidden>' in no_db and 'id="exams-hints" class="muted">' in no_db
        assert '[access_log.database]' in no_db and 'The users are anonymous' not in no_db and 'data-database="false"' in no_db
        anonymous = render('exams.html', instructor=True, exams_database=True, exams_available=False, exam_defaults=defaults)
        assert 'id="exams-new" class="primary" hidden>' in anonymous and 'The users are anonymous' in anonymous
        assert '[access_log.database]' not in anonymous and 'data-available="false"' in anonymous
        # the Group column of the members with a group source
        with_groups = render('exams.html', instructor=True, exams_database=True, exams_available=True,
                             exam_defaults=defaults, group_sources=True)
        assert 'data-group-sources="true"' in with_groups and 'data-sort="group">' in with_groups
        assert 'data-sort="group" hidden' not in with_groups

    def test_project_page_of_a_spectator(self):
        """The page in the iframe of /present/{id}: the data attributes project.js keys on, no
        control of the presenter's, no navigation out of the frame, the presenter named."""
        html = render('project.html', host='a01', rln=RLN, api_base=API_BASE, instructor=False,
                      presentation={'id': 'pres1', 'presenter': 'Pr. Of'})
        assert 'data-presentation="pres1"' in html and 'data-presenter="Pr. Of"' in html
        assert 'Presented by Pr. Of' in html and 'id="presenter-name"' in html and 'id="ended-banner"' in html
        assert 'id="close-project" class="danger" hidden>' in html
        assert 'id="present"' not in html and 'id="presentation-bar"' not in html and 'id="focus-student"' not in html
        assert 'href="/open"' not in html and 'href="/projects">Back' not in html
        assert 'id="tabbar"' in html and 'id="panes"' in html and '/static/js/project.js' in html
        assert 'id="leave-presentation"' not in html                       # a student stays
        # an instructor in the audience is a spectator like the others, but may leave (the button
        # is shown by project.js in the iframe)
        html = render('project.html', host='a01', rln=RLN, api_base=API_BASE, instructor=True,
                      presentation={'id': 'pres1', 'presenter': 'Pr. Of'})
        assert 'id="present"' not in html and 'id="presentation-bar"' not in html
        assert '<button type="button" id="leave-presentation" hidden>Leave the presentation</button>' in html
        assert html.index('id="leave-presentation"') < html.index('id="close-project"')

    def test_project_page_escapes_the_presenter(self):
        html = render('project.html', host='a01', rln=RLN, api_base=API_BASE, presentation={'id': 'x', 'presenter': '<b>'})
        assert 'Presented by <b>' not in html and 'Presented by &lt;b&gt;' in html

    def test_project_page_escapes_the_name(self):
        html = render('project.html', host='a01', rln='x"<b>', api_base='/api/projects/a01/x%22%3Cb%3E', instructor=False)
        assert 'x"<b>' not in html and 'x&#34;&lt;b&gt;' in html

    def test_no_inline_script(self):
        """The CSP of the portal allows the scripts of /static only."""
        for name in template_names() + partial_names():
            text = (TEMPLATES / name).read_text(encoding='utf-8')
            for match in re.finditer(r'<script\b([^>]*)>(.*?)</script>', text, re.S):
                assert 'src=' in match.group(1) and not match.group(2).strip(), name
            assert not re.search(r'\son\w+\s*=', text), name   # no onclick="..."

    def test_static_references_exist(self):
        pages = every_page()
        assert len(pages) == len(template_names())      # every template but base.html, the project page twice
        # the image of the end overlay of an exam is referenced by exam.js, not by a template
        assert (STATIC / 'img' / 'thats_all_folks.svg').is_file()
        assert "'/static/img/thats_all_folks.svg'" in (JS / 'exam.js').read_text(encoding='utf-8')
        checked = 0
        for html in pages:
            references = static_references(html)
            assert references, "a page without any static file"
            for ref in references:
                relative = ref[len('/static/'):]
                if relative.startswith(VENDORED):
                    continue
                assert (STATIC / relative).is_file(), ref
                checked += 1
        assert checked >= 3

    def test_every_url_under_the_sub_path(self):
        """Served under a sub-path (``base_path`` of web.toml) a page names nothing outside it:
        every href, src and action starts with it, but the language links (relative) and the
        institution's link (another site).  The paths the scripts read (``data-api-base``,
        ``data-join-url``) stay those of the application: ``base_path.js`` adds the sub-path, given
        in ``data-base-path`` by every page."""
        site = {'name': 'IUT', 'url': 'https://www.example.org/', 'logo_url': '/site/logo'}
        pages = every_page(base_path=BASE_PATH, site=site, webconf=True, webconf_private=True)
        pages.append(render('login.html', identity=None, auth_mode='ldap', base_path=BASE_PATH))
        pages.append(render('projects.html', auth_mode='proxy', logout_url='/apache-logout', base_path=BASE_PATH))
        checked = 0
        for html in pages:
            assert f'data-base-path="{BASE_PATH}"' in html
            for attribute, _quote, value in URL_ATTRIBUTE.findall(html):
                if value.startswith('?') or value == site['url']:
                    continue
                assert value.startswith(BASE_PATH + '/'), f'{attribute}="{value}"'
                checked += 1
        assert checked > 60
        project = render('project.html', host='a01', rln=RLN, api_base=API_BASE, base_path=BASE_PATH, site=site)
        assert f'data-api-base="{API_BASE}"' in project
        assert f'href="{BASE_PATH}{API_BASE}/schema.pdf"' in project and f'src="{BASE_PATH}/site/logo"' in project
        assert f'src="{BASE_PATH}/static/js/project.js"' in project and f'action="{BASE_PATH}/logout"' in project
        left = render('webconf_left.html', webconf_id='r1', base_path=BASE_PATH)
        assert 'data-join-url="/api/webconfs/r1/join"' in left and f'href="{BASE_PATH}/static/css/sre.css"' in left
        # at the root of a host name: the pages as they always were
        assert 'data-base-path=""' in render('projects.html') and 'href="/static/css/sre.css"' in render('projects.html')

    def test_no_root_absolute_url_in_a_template(self):
        """No template writes a URL of the site from the root: every branch of every page goes
        through ``{{ base_path }}`` (the rendering test above only sees the branches it takes)."""
        assert partial_names() == ['_styles.html']
        for name in template_names() + partial_names():
            text = (TEMPLATES / name).read_text(encoding='utf-8')
            for match in re.finditer(r"""(?<![\w-])(?:href|src|action)=["']/[^"']*""", text):
                pytest.fail(f"{name}: {match.group(0)}")
            for match in re.finditer(r"""(?<![\w-])(?:href|src|action)=["']\{\{\s*(\w+)""", text):
                # a value that starts with a variable: the sub-path, or a URL of the configuration
                assert match.group(1) in ('base_path', 'site'), f"{name}: {match.group(0)}"
            if name in partial_names():
                continue        # a piece of a page: the page carries the sub-path
            assert 'data-base-path="{{ base_path }}"' in text or '{% extends "base.html" %}' in text, name

    def test_js_imports_exist(self):
        """Every relative import of a module names an existing module."""
        for module in js_modules():
            for match in re.finditer(r"""(?:import|from)\s+['"](\.{1,2}/[^'"]+)['"]""", module.read_text()):
                target = (module.parent / match.group(1)).resolve()
                assert target.is_file(), f"{module.name} imports {match.group(1)}"


# ---------------------------------------------------------------------------------------------
# translations
# ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize('lang', PO_LANGS)
class TestTranslations:
    def test_po_and_mo_exist(self, lang):
        assert po_of(lang).is_file()
        assert po_of(lang).with_suffix('.mo').is_file(), "run msgfmt (make web-translations)"

    def test_every_string_of_the_templates_and_the_js_is_translated(self, lang):
        entries = parse_po(po_of(lang))
        missing = set()
        found = 0
        sources = [TEMPLATES / name for name in template_names() + partial_names()] + js_modules()
        for source in sources:
            for match in TRANSLATED_STRING.finditer(source.read_text(encoding='utf-8')):
                text = PO_ESCAPE.sub(lambda m: PO_ESCAPES.get(m.group(1), m.group(1)), match.group(2))
                found += 1
                if not entries.get(text):
                    missing.add(text)
        assert found > 50
        assert not missing, f"untranslated: {sorted(missing)}"

    def test_placeholders_kept_in_translations(self, lang):
        for msgid, msgstr in parse_po(po_of(lang)).items():
            if not msgid:
                continue
            assert set(re.findall(r'\{\w+\}', msgid)) == set(re.findall(r'\{\w+\}', msgstr)), msgid

    def test_mo_matches_po(self, lang):
        import gettext
        translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
        for msgid, msgstr in parse_po(po_of(lang)).items():
            if msgid:
                assert translation.gettext(msgid) == msgstr, msgid


class TestSavedProjects:
    """The saved projects in the pages ([saves] of web.toml: the ``saves`` flag of the context):
    their link in every page, the Save Project button of a project page, their own page."""

    def test_link_of_every_user(self):
        html = render('projects.html', saves=True)
        assert '<a href="/saves" class="saves-link">Saved projects</a>' in html
        # after the links of the page itself, before those of the instructors
        html = render('watch.html', instructor=True, saves=True)
        assert html.index('href="/open"') < html.index('class="saves-link"') < html.index('class="watch-link"')
        # under a sub-path
        assert 'href="/sre/saves"' in render('projects.html', saves=True, base_path='/sre')
        # not without the saved projects (and an anonymous user never has the flag)
        for page in (render('projects.html'), render('open.html'), render('watch.html', instructor=True),
                     render('project.html', host='a01', rln=RLN, api_base=API_BASE)):
            assert 'saves-link' not in page and 'save-project' not in page

    def test_save_button_of_a_project(self):
        html = render('project.html', host='a01', rln=RLN, api_base=API_BASE, saves=True)
        # hidden until the project says it may be saved (project.js: the lab allows it, the host has the saves)
        assert '<button type="button" id="save-project" hidden' in html and 'Save Project' in html
        assert html.index('id="save-project"') < html.index('id="close-project"')
        # nothing to download: a button, never a link to a file
        assert 'download>Save' not in html and 'href="/api/projects/a01/' + RLN + '/save"' not in html
        # never on a presentation: a spectator saves nothing
        shown = render('project.html', host='a01', rln=RLN, api_base=API_BASE, saves=True,
                       presentation={'id': 'x', 'presenter': 'P'})
        assert 'id="save-project"' not in shown
        source = (JS / 'project.js').read_text(encoding='utf-8')
        assert "saveButton.hidden = spectator || !project.can_save" in source
        assert "openSaveDialog({url: ctx.url('/save')})" in source

    def test_page_of_a_student(self):
        html = render('saves.html', saves=True)
        for element in ('saves-quota', 'saves-refresh', 'saves-notice', 'progress', 'saves-mine-box', 'saves-mine',
                        'saves-shared-box', 'saves-shared'):
            assert f'id="{element}"' in html, element
        # the list of every save, its filter and the instructor-mode restore are the instructors'
        for element in ('saves-views', 'saves-filter', 'saves-instructor-mode', 'saves-all-box', 'saves-all',
                        'saves-space'):
            assert f'id="{element}"' not in html, element
        assert '<section id="saves-shared-box" hidden>' in html
        assert 'class="grid watch saves"' in html and '/static/js/saves.js' in html
        for key in ('lab', 'comment', 'saved_at', 'size', 'shared_with', 'owner'):
            assert f'data-sort="{key}"' in html, key
        assert 'href="/projects"' in html and 'href="/open"' in html

    def test_page_of_an_instructor(self):
        html = render('saves.html', saves=True, instructor=True)
        for element in ('saves-views', 'saves-filter', 'saves-instructor-mode', 'saves-all-box', 'saves-all',
                        'saves-count', 'saves-space'):
            assert f'id="{element}"' in html, element
        assert 'data-view="mine" aria-pressed="true"' in html and 'data-view="all" aria-pressed="false"' in html
        assert '<section id="saves-all-box" hidden>' in html and 'data-sort="group"' in html
        assert 'class="grid watch saves striped"' in html

    def test_modules(self):
        """saves.js and the save dialog share their texts and their URL with saves_model.js /
        save_dialog.js; a restore is run like a start (creation.js)."""
        page = (JS / 'saves.js').read_text(encoding='utf-8')
        dialog = (JS / 'save_dialog.js').read_text(encoding='utf-8')
        assert "from './saves_model.js'" in page and "from './saves_model.js'" in dialog
        assert "import {saveUrl} from './save_dialog.js'" in page
        assert 'runCreation(progress' in page and 'projectUrl(result.host, result.running_lab_name)' in page
        assert "e.data.code === 'quota'" in dialog and "siteUrl('/saves')" in dialog
        # the model touches no page: it runs under node
        model = (JS / 'saves_model.js').read_text(encoding='utf-8')
        assert 'document.' not in model and 'window.' not in model


# ---------------------------------------------------------------------------------------------
# JavaScript
# ---------------------------------------------------------------------------------------------

_JS_RUNTIME: list = []      # the JsRuntime resolved once per session, or the reason of the skip


class JsRuntime:
    """What runs the ES modules of the tests below: node or bun of the machine, or bun in a
    container of the ``oven/bun`` image when the machine has none (``SRE_TEST_JS``, at the top)."""

    def __init__(self, executable: str, image: str | None = None):
        self.executable = executable        # node, bun, or the docker client
        self.image = image                  # the image of the container, None for a runtime of the machine

    @classmethod
    def resolve(cls) -> 'JsRuntime':
        """The runtime of the session, probed once (the daemon, the pull of the image); the test
        is skipped when there is none."""
        if not _JS_RUNTIME:
            _JS_RUNTIME.append(cls._resolve(os.environ.get(JS_RUNTIME_ENV, '')))
        if isinstance(_JS_RUNTIME[0], str):
            pytest.skip(_JS_RUNTIME[0])
        return _JS_RUNTIME[0]

    @classmethod
    def _resolve(cls, spec: str) -> 'JsRuntime | str':
        """The runtime ``spec`` (the value of SRE_TEST_JS) asks for, or the reason of the skip."""
        if spec == JS_DOCKER or spec.startswith(JS_DOCKER + ':'):
            return cls._docker(spec[len(JS_DOCKER) + 1:] or JS_DOCKER_IMAGE)
        for name in ([spec] if spec else ['node', 'bun']):
            executable = shutil.which(name)
            if executable:
                return cls(executable)
        if spec:
            return f"{JS_RUNTIME_ENV}={spec}: no such JavaScript runtime"
        return f"neither node nor bun is installed ({JS_RUNTIME_ENV}=docker runs bun in a container)"

    @classmethod
    def _docker(cls, image: str) -> 'JsRuntime | str':
        """Bun in a container of ``image``: the daemon probed, the image pulled when missing."""
        docker = shutil.which(JS_DOCKER)
        if docker is None:
            return f"{JS_RUNTIME_ENV}={JS_DOCKER}: docker is not installed"
        try:
            probe = subprocess.run([docker, 'version', '--format', '{{.Server.Version}}'],
                                   capture_output=True, text=True, timeout=JS_DOCKER_PROBE_TIMEOUT)
            if probe.returncode:
                return f"Docker daemon not reachable: {_last_line(probe.stderr)}"
            present = subprocess.run([docker, 'image', 'inspect', image], capture_output=True, text=True,
                                     timeout=JS_DOCKER_PROBE_TIMEOUT)
            if present.returncode:
                pull = subprocess.run([docker, 'pull', '--quiet', image], capture_output=True, text=True,
                                      timeout=JS_DOCKER_PULL_TIMEOUT)
                if pull.returncode:
                    return f"cannot pull {image}: {_last_line(pull.stderr)}"
        except subprocess.TimeoutExpired as e:
            return f"docker does not answer: {e}"
        return cls(docker, image)

    def run(self, directory: Path, script: str, *args: str) -> str:
        """The stdout of ``script``, an ES module of ``directory``, run with ``args``."""
        if self.image is None:
            argv = [self.executable, str(directory / script), *args]
        else:
            # the caller's uid: pytest creates the directory with mode 0700 and the image would run
            # as its own user `bun`; a writable HOME for the runtime; no network: the modules import
            # nothing but each other
            argv = [self.executable, 'run', '--rm', '--network', 'none', '--user', f'{os.getuid()}:{os.getgid()}',
                    '--env', 'HOME=/tmp', '--volume', f'{directory}:/work:ro', '--workdir', '/work',
                    self.image, 'bun', script, *args]
        completed = subprocess.run(argv, capture_output=True, text=True, timeout=JS_DOCKER_PROBE_TIMEOUT)
        if completed.returncode:
            pytest.fail(f"{script} exited {completed.returncode}:\n{completed.stderr}")
        return completed.stdout


def _last_line(text: str) -> str:
    """The last line of a docker error, up to its first `; ` (the hints of the client)."""
    lines = text.strip().splitlines()
    return lines[-1].split('; ')[0] if lines else ''


@pytest.fixture
def js() -> JsRuntime:
    """The JavaScript runtime of the session (skips the test without one)."""
    return JsRuntime.resolve()


def js_project(directory: Path, runner: str, *modules: str) -> str:
    """``modules`` of web/static/js copied into ``directory`` next to ``run.mjs`` = ``runner`` and
    the package.json making them ES modules; returns the name of the runner.  ``base_path.js``
    comes along: a leaf without import that i18n.js, api.js and others import.  So do
    ``lab_html.js`` and its rules (``LAB_HTML_MODULES``), which form.js imports: they touch the
    DOM only when a text of a lab is shown, never when they are loaded."""
    for name in (*modules, BASE_PATH_MODULE, *LAB_HTML_MODULES):
        shutil.copy(JS / name, directory / name)
    (directory / 'package.json').write_text('{"type": "module"}\n')
    (directory / 'run.mjs').write_text(runner)
    return 'run.mjs'


class TestJsRuntime:
    """The resolution of SRE_TEST_JS and the command lines (Docker itself is never called)."""

    def test_resolution(self, monkeypatch):
        found = {'node': '/usr/bin/node', 'bun': '/usr/local/bin/bun', 'docker': '/usr/bin/docker'}
        monkeypatch.setattr(shutil, 'which', lambda name: found.get(name))
        assert JsRuntime._resolve('').executable == '/usr/bin/node'
        assert JsRuntime._resolve('bun').executable == '/usr/local/bin/bun'
        assert JsRuntime._resolve('deno') == 'SRE_TEST_JS=deno: no such JavaScript runtime'
        found.pop('node')
        assert JsRuntime._resolve('').executable == '/usr/local/bin/bun'
        found.pop('bun')
        assert JsRuntime._resolve('') == ('neither node nor bun is installed '
                                          '(SRE_TEST_JS=docker runs bun in a container)')
        found.pop('docker')
        assert JsRuntime._resolve('docker') == 'SRE_TEST_JS=docker: docker is not installed'
        images = []
        monkeypatch.setattr(JsRuntime, '_docker',
                            classmethod(lambda cls, image: images.append(image) or cls('/usr/bin/docker', image)))
        assert JsRuntime._resolve('docker').image == JS_DOCKER_IMAGE
        assert JsRuntime._resolve('docker:oven/bun:1-slim').image == 'oven/bun:1-slim'
        assert images == [JS_DOCKER_IMAGE, 'oven/bun:1-slim']

    def test_command_lines(self, monkeypatch, tmp_path):
        calls = []

        def fake_run(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout='"ok"', stderr='')

        monkeypatch.setattr(subprocess, 'run', fake_run)
        assert JsRuntime('/usr/bin/node').run(tmp_path, 'run.mjs', 'a', 'b') == '"ok"'
        assert calls[0] == ['/usr/bin/node', str(tmp_path / 'run.mjs'), 'a', 'b']
        assert JsRuntime('/usr/bin/docker', 'oven/bun:1-alpine').run(tmp_path, 'run.mjs', 'a') == '"ok"'
        argv = calls[1]
        assert argv[:3] == ['/usr/bin/docker', 'run', '--rm']
        assert argv[-4:] == ['oven/bun:1-alpine', 'bun', 'run.mjs', 'a']      # the runner relative to /work
        assert argv[argv.index('--user') + 1] == f'{os.getuid()}:{os.getgid()}'
        assert argv[argv.index('--volume') + 1] == f'{tmp_path}:/work:ro'
        assert argv[argv.index('--network') + 1] == 'none'

    def test_failure_reported_with_stderr(self, monkeypatch, tmp_path):
        monkeypatch.setattr(subprocess, 'run',
                            lambda argv, **kw: subprocess.CompletedProcess(argv, 1, stdout='', stderr='boom'))
        with pytest.raises(pytest.fail.Exception, match='run.mjs exited 1:\nboom'):
            JsRuntime('/usr/bin/node').run(tmp_path, 'run.mjs')


#: what GET /api/labs gives: the root in the "title" mode (its directories first by label, then
#: its labs by label, accents and case ignored, "TP 2" before "TP 10"), z in the "manual" mode
#: (the order of the CLI kept), a without title; the titles resolve to English (init() never ran)
LAB_TREE_IN = [
    {'name': 'tp10.py', 'title': 'TP 10', 'kind': 'lab', 'sort': 'title'},
    {'name': 'z', 'title': {'en': 'Zone', 'fr': 'La zone'}, 'kind': 'dir', 'sort': 'title'},
    {'name': 'z/b.py', 'title': None, 'kind': 'lab', 'sort': 'manual'},
    {'name': 'z/a.py', 'title': 'Alpha', 'kind': 'lab', 'sort': 'manual'},
    {'name': 'a', 'title': None, 'kind': 'dir', 'sort': 'title'},
    {'name': 'a/x.py', 'title': None, 'kind': 'lab', 'sort': 'name'},
    {'name': 'tp2.py', 'title': 'TP 2', 'kind': 'lab', 'sort': 'title'},
    {'name': 'e.py', 'title': {'en': 'Study', 'fr': 'Étude'}, 'kind': 'lab', 'sort': 'title'},
    {'name': 'f.py', 'title': 'Étude', 'kind': 'lab', 'sort': 'title'},
    {'name': 'arp.py', 'title': None, 'kind': 'lab', 'sort': 'title'},
]
#: [name, label, titled, children] per directory, [name, label, titled] per lab
LAB_TREE_OUT = [
    ['a', 'a', False, [['a/x.py', 'x', False]]],
    ['z', 'Zone', True, [['z/b.py', 'b', False], ['z/a.py', 'Alpha', True]]],
    ['arp.py', 'arp', False], ['f.py', 'Étude', True], ['e.py', 'Study', True],
    ['tp2.py', 'TP 2', True], ['tp10.py', 'TP 10', True],
]
LAB_TREE_RUNNER = """\
import {labTree} from './tree.js';

const outline = (node) => [
  ...node.dirs.map((dir) => [dir.name, dir.label, dir.titled, outline(dir)]),
  ...node.leaves.map((leaf) => [leaf.name, leaf.label, leaf.titled]),
];
process.stdout.write(JSON.stringify(outline(labTree(JSON.parse(process.argv[2]), process.argv[3]))));
"""


class TestLabTreeOrder:
    """``labTree()`` of tree.js run by the ``js`` runtime (node, bun, or bun in a container:
    SRE_TEST_JS), skipped without one: the Open page keeps the order of the CLI but for the
    "title" mode, sorted by label."""

    def test_order(self, tmp_path, js):
        runner = js_project(tmp_path, LAB_TREE_RUNNER, 'tree.js', 'i18n.js', 'ui.js')
        assert json.loads(js.run(tmp_path, runner, json.dumps(LAB_TREE_IN), 'fr')) == LAB_TREE_OUT


#: what GET /api/labs gives for directories in the manual mode cut into groups by subtitles (the
#: first entry of a group carries the text, a string or texts by language): the top directory
#: (a lab, then a group of one directory, then a group of a directory and a lab), s4 (two groups,
#: the second one a sub-directory then a lab); "tools" is in the name mode, its lab listed before
#: its sub-directory (what no CLI does), and a subtitle outside the manual mode is not one
SUBTITLE_TREE_IN = [
    {'name': 'intro.py', 'title': 'Introduction', 'kind': 'lab', 'sort': 'manual'},
    {'name': 's4', 'title': None, 'kind': 'dir', 'sort': 'manual',
     'subtitle': {'en': 'Second year', 'fr': 'Deuxième année'}},
    {'name': 's4/dhcp.py', 'title': 'DHCP', 'kind': 'lab', 'sort': 'manual', 'subtitle': 'Addressing'},
    {'name': 's4/dns.py', 'title': None, 'kind': 'lab', 'sort': 'manual'},
    {'name': 's4/routing', 'title': None, 'kind': 'dir', 'sort': 'manual', 'subtitle': {'fr': 'Routage'}},
    {'name': 's4/routing/ospf.py', 'title': None, 'kind': 'lab', 'sort': 'title', 'subtitle': 'Not manual'},
    {'name': 's4/rip.py', 'title': 'RIP', 'kind': 'lab', 'sort': 'manual'},
    {'name': 'tools', 'title': None, 'kind': 'dir', 'sort': 'manual', 'subtitle': 'Tools'},
    {'name': 'tools/ssh.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'subtitle': 'Not manual'},
    {'name': 'tools/deep', 'title': None, 'kind': 'dir', 'sort': 'name'},
    {'name': 'tools/deep/z.py', 'title': None, 'kind': 'lab', 'sort': 'name'},
    {'name': 'last.py', 'title': None, 'kind': 'lab', 'sort': 'manual'},
]


def subtitle_tree_out(year, routing):
    """[subtitle, kind, name, children] of each node, in the order drawn."""
    return [
        ['', 'lab', 'intro.py', []],
        [year, 'dir', 's4', [
            ['Addressing', 'lab', 's4/dhcp.py', []], ['', 'lab', 's4/dns.py', []],
            [routing, 'dir', 's4/routing', [['', 'lab', 's4/routing/ospf.py', []]]],
            ['', 'lab', 's4/rip.py', []]]],
        ['Tools', 'dir', 'tools', [
            ['', 'dir', 'tools/deep', [['', 'lab', 'tools/deep/z.py', []]]], ['', 'lab', 'tools/ssh.py', []]]],
        ['', 'lab', 'last.py', []],
    ]


SUBTITLE_TREE_RUNNER = """\
globalThis.document = {documentElement: {lang: process.argv[3]}};
globalThis.fetch = async () => ({ok: false});
const {init} = await import('./i18n.js');
await init();
const {labTree} = await import('./tree.js');

const outline = (node) => node.children.map((child) => [child.subtitle, child.kind, child.name, outline(child)]);
const root = labTree(JSON.parse(process.argv[2]));
process.stdout.write(JSON.stringify({
  outline: outline(root),
  lists: [root.dirs.map((dir) => dir.name), root.leaves.map((leaf) => leaf.name)],
}));
"""


class TestLabTreeSubtitles:
    """``labTree()`` of tree.js under the ``js`` runtime: the subtitle of the first entry of a
    group of a "manual" directory, in the language of the page, and ``children``, the content of
    a directory as it is drawn: the order of the entries in the "manual" mode (its
    sub-directories and its labs may alternate), the sub-directories first otherwise."""

    def _run(self, tmp_path, js, lang):
        runner = js_project(tmp_path, SUBTITLE_TREE_RUNNER, 'tree.js', 'i18n.js', 'ui.js')
        return json.loads(js.run(tmp_path, runner, json.dumps(SUBTITLE_TREE_IN), lang))

    def test_groups_in_the_order_of_the_entries(self, tmp_path, js):
        out = self._run(tmp_path, js, 'en')
        assert out['outline'] == subtitle_tree_out('Second year', 'Routage')     # no English text: the one there is
        # the two lists stay: the sub-directories, the labs
        assert out['lists'] == [['s4', 'tools'], ['intro.py', 'last.py']]

    def test_language_of_the_page(self, tmp_path, js):
        assert self._run(tmp_path, js, 'fr')['outline'] == subtitle_tree_out('Deuxième année', 'Routage')

    def test_the_other_trees_list_their_children_too(self, tmp_path, js):
        """Without subtitle nor manual mode, ``children`` is the sub-directories then the labs
        (the tree of ``TestLabTreeOrder``, whose labels are the English ones)."""
        runner = js_project(tmp_path, SUBTITLE_TREE_RUNNER, 'tree.js', 'i18n.js', 'ui.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps(LAB_TREE_IN), 'en'))
        assert [[name, [child[2] for child in children]] for _, _, name, children in out['outline']] == [
            [entry[0], [child[0] for child in entry[3]] if len(entry) > 3 else []] for entry in LAB_TREE_OUT]


#: what GET /api/labs gives when the titles.json of the labs tell their languages (the lab's own
#: first): a list of codes on some labs, nothing or something else on the others; never read on
#: a directory
LANGUAGE_TREE_IN = [
    {'name': 's4', 'title': None, 'kind': 'dir', 'sort': 'name', 'languages': ['fr']},
    {'name': 's4/ospf.py', 'title': 'OSPF', 'kind': 'lab', 'sort': 'title', 'languages': ['fr', 'de', 'en']},
    {'name': 's4/dns.py', 'title': 'DNS', 'kind': 'lab', 'sort': 'title', 'languages': ['en']},
    {'name': 's4/old.py', 'title': None, 'kind': 'lab', 'sort': 'title'},
    {'name': 'a.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'languages': 'fr'},
    {'name': 'b.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'languages': ['fr', 7, '', None, 'en']},
    {'name': 'c.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'languages': {'fr': 'en'}},
    {'name': 'd.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'languages': []},
]

LANGUAGE_TREE_RUNNER = """\
import {labTree, languageCodes} from './tree.js';

const outline = (node) => node.children.map((child) => [child.name, child.languages, outline(child)]);
process.stdout.write(JSON.stringify({
  outline: outline(labTree(JSON.parse(process.argv[2]), 'en')),
  codes: [languageCodes(['fr', 'en']), languageCodes(undefined), languageCodes(null), languageCodes('fr')],
}));
"""


class TestLabTreeLanguages:
    """``labTree()`` of tree.js under the ``js`` runtime: the languages of a lab on its node, as
    its entry lists them (the lab's own first: never sorted), ``[]`` for a lab that tells none;
    they follow the lab in a directory sorted by title."""

    def test_languages_of_the_labs(self, tmp_path, js):
        runner = js_project(tmp_path, LANGUAGE_TREE_RUNNER, 'tree.js', 'i18n.js', 'ui.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps(LANGUAGE_TREE_IN)))
        assert out['outline'] == [
            ['s4', [], [['s4/dns.py', ['en'], []], ['s4/old.py', [], []], ['s4/ospf.py', ['fr', 'de', 'en'], []]]],
            ['a.py', [], []], ['b.py', ['fr', 'en'], []], ['c.py', [], []], ['d.py', [], []]]
        assert out['codes'] == [['fr', 'en'], [], [], []]


#: what GET /api/labs gives a user who can save projects: `save_restore: true` on the labs whose
#: projects may be saved and restored, nothing (or something that is not `true`) on the others;
#: never read on a directory
SAVE_TREE_IN = [
    {'name': 's4', 'title': None, 'kind': 'dir', 'sort': 'name', 'save_restore': True},
    {'name': 's4/ospf.py', 'title': 'OSPF', 'kind': 'lab', 'sort': 'title', 'save_restore': True},
    {'name': 's4/dns.py', 'title': 'DNS', 'kind': 'lab', 'sort': 'title'},
    {'name': 'a.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'save_restore': True, 'languages': ['fr']},
    {'name': 'b.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'save_restore': False},
    {'name': 'c.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'save_restore': 1},
    {'name': 'd.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'save_restore': 'true'},
    {'name': 'e.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'save_restore': [True]},
]

SAVE_TREE_RUNNER = """\
import {labTree, savable} from './tree.js';

const outline = (node) => node.children.map((child) => [child.name, child.saveRestore, outline(child)]);
const root = labTree(JSON.parse(process.argv[2]), 'en');
process.stdout.write(JSON.stringify({
  outline: outline(root),
  root: root.saveRestore,
  languages: root.leaves.map((leaf) => leaf.languages),
  marks: [savable({save_restore: true}), savable({save_restore: 1}), savable({save_restore: 'true'}), savable({}),
          savable(undefined), savable(null)],
}));
"""


class TestLabTreeSaveRestore:
    """``labTree()`` of tree.js under the ``js`` runtime: the mark of the labs whose projects may
    be saved and restored, a boolean on every node, true for the ``save_restore: true`` of a lab
    entry alone (never a directory, never a value that is only truthy); it follows the lab in a
    directory sorted by title and leaves the languages alone."""

    def test_save_mark_of_the_labs(self, tmp_path, js):
        runner = js_project(tmp_path, SAVE_TREE_RUNNER, 'tree.js', 'i18n.js', 'ui.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps(SAVE_TREE_IN)))
        assert out['outline'] == [
            ['s4', False, [['s4/dns.py', False, []], ['s4/ospf.py', True, []]]],
            ['a.py', True, []], ['b.py', False, []], ['c.py', False, []], ['d.py', False, []], ['e.py', False, []]]
        assert out['root'] is False
        assert out['languages'] == [['fr'], [], [], [], []]
        assert out['marks'] == [True, False, False, False, False, False]


#: resolveText() of i18n.js for a page language (argv[2]) on [value, defaultLanguage] pairs (argv[3])
RESOLVE_TEXT_RUNNER = """\
globalThis.document = {documentElement: {lang: process.argv[2]}};
globalThis.fetch = async () => ({ok: false});
const {init, resolveText} = await import('./i18n.js');
await init();
process.stdout.write(JSON.stringify(JSON.parse(process.argv[3]).map(([value, lang]) => resolveText(value, lang))));
"""


class TestResolveText:
    """The lab texts of the API in the browser: the language of the page, then English, then the
    default language given (a German user reads the English text of a French lab)."""

    CASES = [[{'fr': 'Routage', 'en': 'Routing'}, 'fr'], [{'fr': 'Routage'}, 'fr'], [{'it': 'Instradamento'}, 'fr'],
             ['plain', 'fr'], [None, 'fr'], [{'fr': 'Routage', 'en': 'Routing', 'de': 'Routing (de)'}, 'fr']]

    @pytest.mark.parametrize('page, expected', [
        ('de', ['Routing', 'Routage', 'Instradamento', 'plain', '', 'Routing (de)']),
        ('fr', ['Routage', 'Routage', 'Instradamento', 'plain', '', 'Routage']),
        ('en', ['Routing', 'Routage', 'Instradamento', 'plain', '', 'Routing'])])
    def test_order(self, tmp_path, js, page, expected):
        runner = js_project(tmp_path, RESOLVE_TEXT_RUNNER, 'i18n.js')
        assert json.loads(js.run(tmp_path, runner, page, json.dumps(self.CASES))) == expected


#: what GET /api/labs gives with READMEs (readme_html: html by language, "" being README.md): the
#: top directory (the entry without name), s4 with README.md alone, s5 with two variants and no
#: README.md, s6 with a German variant alone, s7 without any; a README on a lab is ignored
README_TREE_IN = [
    {'name': '', 'title': None, 'kind': 'dir', 'sort': 'name',
     'readme_html': {'': '<h1>Welcome</h1>', 'fr': '<h1>Bienvenue</h1>', 'en': '<h1>Hello</h1>'}},
    {'name': 's4', 'title': None, 'kind': 'dir', 'sort': 'name', 'readme_html': {'': '<p>S4</p>'}},
    {'name': 's4/x.py', 'title': None, 'kind': 'lab', 'sort': 'name', 'readme_html': {'': '<p>lab</p>'}},
    {'name': 's5', 'title': None, 'kind': 'dir', 'sort': 'name',
     'readme_html': {'fr': '<p>S5 fr</p>', 'en': '<p>S5 en</p>'}},
    {'name': 's5/y.py', 'title': None, 'kind': 'lab', 'sort': 'name'},
    {'name': 's6', 'title': None, 'kind': 'dir', 'sort': 'name', 'readme_html': {'de': '<p>S6 de</p>', 'fr': ''}},
    {'name': 's6/z.py', 'title': None, 'kind': 'lab', 'sort': 'name'},
    {'name': 's7', 'title': None, 'kind': 'dir', 'sort': 'name'},
    {'name': 's7/w.py', 'title': None, 'kind': 'lab', 'sort': 'name'},
]
README_TREE_RUNNER = """\
import {labTree, pickReadme} from './tree.js';

const root = labTree(JSON.parse(process.argv[2]), process.argv[3]);
const readmes = {'': root.readme};
for (const dir of root.dirs) {
  readmes[dir.name] = dir.readme;
}
process.stdout.write(JSON.stringify({
  readmes,
  names: [...root.dirs.map((dir) => dir.name), ...root.leaves.map((leaf) => leaf.name)],
  leaves: root.dirs.map((dir) => dir.leaves.map((leaf) => leaf.readme)),
  picks: JSON.parse(process.argv[4]).map(([readme, lang]) => pickReadme(readme, lang)),
}));
"""
#: [readme, language] → the text picked: the variant of the language, else README.md, else the
#: English variant, else any variant by language code; '' without any text
README_PICKS = [
    [{'': 'default', 'fr': 'français', 'en': 'english'}, 'fr', 'français'],
    [{'': 'default', 'en': 'english'}, 'fr', 'default'],        # README.md before the other languages
    [{'fr': 'français', 'en': 'english'}, 'de', 'english'],
    [{'fr': 'français', 'de': 'deutsch'}, 'en', 'deutsch'],     # any, by language code
    [{'fr': '', '': 'default'}, 'fr', 'default'],               # an empty variant is none
    [{'': '', 'fr': 3}, 'fr', ''], [None, 'fr', ''], ['text', 'fr', ''], [{}, 'fr', ''],
]


class TestLabTreeReadmes:
    """``labTree()`` / ``pickReadme()`` of tree.js under the ``js`` runtime: the README of each
    directory in the language of the page, the entry without name being the top directory (the
    README of the root, no node), the rule of ``SRE.common.resolve_readme``."""

    def _run(self, tmp_path, js, lang):
        runner = js_project(tmp_path, README_TREE_RUNNER, 'tree.js', 'i18n.js', 'ui.js')
        picks = [[readme, language] for readme, language, _ in README_PICKS]
        return json.loads(js.run(tmp_path, runner, json.dumps(README_TREE_IN), lang, json.dumps(picks)))

    def test_readme_of_each_directory(self, tmp_path, js):
        out = self._run(tmp_path, js, 'fr')
        assert out['names'] == ['s4', 's5', 's6', 's7']                 # the top entry is no node
        assert out['readmes'] == {'': '<h1>Bienvenue</h1>', 's4': '<p>S4</p>', 's5': '<p>S5 fr</p>',
                                  's6': '<p>S6 de</p>', 's7': ''}
        assert out['leaves'] == [[''], [''], [''], ['']]                 # never a README on a lab
        assert [pick for pick in out['picks']] == [expected for _, _, expected in README_PICKS]

    def test_other_language(self, tmp_path, js):
        out = self._run(tmp_path, js, 'de')
        assert out['readmes'] == {'': '<h1>Welcome</h1>', 's4': '<p>S4</p>', 's5': '<p>S5 en</p>',
                                  's6': '<p>S6 de</p>', 's7': ''}

    def test_same_rule_as_the_gui(self):
        """``SRE.common.resolve_readme`` with the languages [page language, "en"] picks the
        same text as ``pickReadme``: the two front-ends show the same README."""
        from SRE.common import resolve_readme
        for readme, language, expected in README_PICKS:
            assert resolve_readme(readme, [language, 'en']) == expected

    def test_open_script_shows_the_readme(self):
        source = (WEB / 'static' / 'js' / 'open.js').read_text()
        assert "getElementById('lab-readme')" in source and 'onDirectory: showReadme' in source
        assert "link.rel = 'noopener noreferrer'" in source
        tree = (WEB / 'static' / 'js' / 'tree.js').read_text()
        assert "const README_KEY = 'readme_html';" in tree
        from sreweb.agent.runner import LAB_README_KEY
        assert LAB_README_KEY == 'readme_html'


# a form with two inline fields (name~N) on one source line, between two fields with a row of
# their own, and a second inline row right after the first
FORM_ROWS_TEXT = ("Intro.\n\n- Hops: @@{routers:[0-9]+}@@\n"
                  "- ICMP message: type @@{icmp_type~4:[0-9]+}@@, code @@{icmp_code~4:[0-9]+}@@\n"
                  "- Protocol: @@{proto~:>UDP|TCP}@@ @@{port~6:[0-9]+}@@ on the wan\n"
                  "- Done: @@{done:?}@@")
FORM_ROWS_RUNNER = """\
import {groupRows} from './form.js';

const label = (chunk) => chunk.type === 'text' ? chunk.html : `<${chunk.name}:${chunk.width || ''}>`;
process.stdout.write(JSON.stringify({
  groups: groupRows(JSON.parse(process.argv[2])).map((group) => [group.inline, group.items.map(label)]),
  empty: [groupRows([]), groupRows(null), groupRows(undefined)],
}));
"""


class TestFormRows:
    """``groupRows()`` of form.js run by the ``js`` runtime on the chunks ``SRE.form_spec`` sends:
    the texts and the inline fields of one source line make one group, drawn as one row; every
    other chunk is alone in its group, drawn as it always was."""

    def test_groups(self, tmp_path, js):
        from SRE.form_spec import chunks_to_json, parse_form_description
        chunks = chunks_to_json(parse_form_description(FORM_ROWS_TEXT), show_instructor=False,
                                markdown=lambda text: text.strip())
        runner = js_project(tmp_path, FORM_ROWS_RUNNER, 'form.js', 'i18n.js', 'ui.js')
        assert json.loads(js.run(tmp_path, runner, json.dumps(chunks))) == {
            'groups': [
                [False, ["Intro.\n\n- Hops:"]], [False, ["<routers:>"]],
                [True, ["- ICMP message: type", "<icmp_type:4>", ", code", "<icmp_code:4>"]],
                [True, ["- Protocol:", "<proto:>", "<port:6>", "on the wan"]],
                [False, ["- Done:"]], [False, ["<done:>"]],
            ],
            'empty': [[], [], []],
        }

    def test_the_form_draws_the_groups(self):
        source = (JS / 'form.js').read_text(encoding='utf-8')
        assert "for (const group of groupRows(chunks))" in source
        assert "el('div', {class: 'form-row inline'})" in source
        assert "size: chunk.width || null" in source
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert ".form .form-row.inline {" in css and "flex-wrap: wrap" in css


GROUPS_MODEL_RUNNER = """\
import {parseKey, normalizeKey, rowGroupKeys, rowMatchesGroup, sortGroups} from './groups_model.js';

const rows = JSON.parse(process.argv[2]);
const keys = [null, '', '1A', 'department:1A', 'custom:Project X', 'department:2B'];
const groups = [{kind: 'custom', name: 'b'}, {kind: 'department', name: '2A'}, {kind: 'directory', name: 'x'},
                {kind: 'department', name: '1A'}, {kind: 'custom', name: 'A'}, {kind: 'custom', name: 'a10'},
                {kind: 'custom', name: 'a9'}];
process.stdout.write(JSON.stringify({
  parsed: ['custom:a:b', '1A', 'nope:x', 'department:1A', ''].map(parseKey),
  normalized: ['1A', 'custom:x', 'directory:y:z'].map(normalizeKey),
  keys: rows.map((row) => [...rowGroupKeys(row)]),
  matches: keys.map((key) => rows.map((row) => rowMatchesGroup(row, key))),
  byKind: sortGroups(groups).map((g) => `${g.kind}:${g.name}`),
  byNameDesc: sortGroups(groups, {key: 'name', asc: false}).map((g) => g.name),
}));
"""
GROUPS_MODEL_ROWS = [{'group': '1A', 'groups': ['department:1A', 'directory:students', 'custom:Project X']},
                     {'group': '', 'groups': []}, {'group': '2B'}]
GROUPS_MODEL_OUT = {
    'parsed': [{'kind': 'custom', 'name': 'a:b'}, {'kind': 'department', 'name': '1A'},
               {'kind': 'department', 'name': 'nope:x'}, {'kind': 'department', 'name': '1A'},
               {'kind': 'department', 'name': ''}],
    'normalized': ['department:1A', 'custom:x', 'directory:y:z'],
    'keys': [['department:1A', 'directory:students', 'custom:Project X'], [], ['department:2B']],
    'matches': [[True, True, True], [False, True, False], [True, False, False], [True, False, False],
                [True, False, False], [False, False, True]],
    'byKind': ['department:1A', 'department:2A', 'directory:x', 'custom:A', 'custom:a9', 'custom:a10', 'custom:b'],
    'byNameDesc': ['x', 'b', 'a10', 'a9', 'A', '2A', '1A'],
}


USERS_MODEL_RUNNER = """\
import {isLogin, isConnected, lastSeen, haystack, matches, sortUsers, ascendingFirst, applyLive, appeared,
        parseState, buildSearch, neighbours, labPath, labRows, periodSince, SORT_KEYS} from './users_model.js';

const input = JSON.parse(process.argv[2]);
const rows = input.rows;
const logins = (list) => list.map((row) => row.login);
process.stdout.write(JSON.stringify({
  logins: input.logins.map(isLogin),
  connected: rows.map(isConnected),
  lastSeen: rows.map((row) => lastSeen(row, 1000)),
  haystack: haystack(rows[0]),
  filtered: input.filters.map((filter) => logins(rows.filter((row) => matches(row, filter)))),
  sorted: input.sorts.map((sort) => logins(sortUsers(rows, sort, 1000))),
  sameWord: [[{login: 'bob'}, {login: 'Bob'}, {login: 'alice'}], [{login: 'Bob'}, {login: 'alice'}, {login: 'bob'}]]
    .map((list) => [{}, {key: 'login', asc: true}, {key: 'login', asc: false}, {key: 'labs', asc: false}]
      .map((sort) => logins(sortUsers(list, sort, 1000)))),
  ascendingFirst: SORT_KEYS.filter(ascendingFirst),
  live: applyLive(rows, input.live).map((row) => [row.login, row.web, row.gui, row.projects, row.open, row.since,
                                                  row.fullname, row.role, row.groups, row.partial === true,
                                                  row.last_eval]),
  liveConnected: logins(applyLive(rows, input.live, 'connected')),
  appeared: appeared(rows, input.live),
  states: input.searches.map(parseState),
  searches: input.searches.map((search) => buildSearch(parseState(search))),
  neighbours: ['alice', 'carol', 'dave', 'zoe'].map((login) => neighbours(rows, login)),
  labPaths: ['sre@dhcp.py', 'a@b@c.py', '', null].map(labPath),
  labRows: labRows(input.labs, input.projects).map((row) => [row.key, row.lab, row.running.length, row.projects,
                                                             row.evaluations, row.first, row.last && row.last.id,
                                                             row.best && row.best.id, row.exam, row.archived]),
  periods: [7, 30, 90, 365, 12, 'x'].map((days) => periodSince(days, 1000000)),
}));
"""
USERS_MODEL_IN = {
    'logins': ['alice', 'a.b-c_d', '', 'a b', 'é', 'x' * 64, 'x' * 65, None],
    'rows': [
        {'login': 'alice', 'fullname': 'Alice Martin', 'group': '1A', 'role': 'student', 'web': 2, 'gui': [], 'projects': 1,
         'open': True, 'since': 900, 'last_session': 500, 'labs': 3, 'last_eval': 800,
         'groups': ['department:1A', 'custom:TP lundi']},
        {'login': 'bob', 'fullname': 'Bob Dupont', 'group': '1A', 'role': 'student', 'web': 0, 'gui': ['a02'], 'projects': 0,
         'open': False, 'since': None, 'last_session': 700, 'labs': 1, 'last_eval': 600, 'groups': ['department:1A']},
        {'login': 'carol', 'fullname': 'Carol Leroy', 'group': '2B', 'role': '', 'web': 0, 'gui': [], 'projects': 0,
         'open': False, 'since': None, 'last_session': None, 'labs': 2, 'last_eval': 900, 'groups': ['department:2B']},
        {'login': 'prof', 'fullname': 'Pr. Of', 'group': '', 'role': 'instructor', 'web': 0, 'gui': [], 'projects': 2,
         'open': True, 'since': 100, 'last_session': 950, 'labs': 0, 'last_eval': None, 'groups': []},
        {'login': 'dave', 'fullname': '', 'group': '2B', 'role': '', 'web': 0, 'gui': [], 'projects': 0, 'open': False,
         'since': None, 'last_session': None, 'labs': None, 'last_eval': None, 'groups': ['department:2B']},
    ],
    'filters': [{}, {'filter': 'ali'}, {'filter': '1a'}, {'filter': 'MARTIN alice'}, {'filter': 'lundi'},
                {'filter': 'bob 2b'}, {'role': 'student'}, {'role': 'instructor'}, {'filter': '2b', 'role': ''},
                {'filter': '  '}, {'filter': 'bob', 'role': 'instructor'}],
    'sorts': [{}, {'key': 'login', 'asc': True}, {'key': 'login', 'asc': False}, {'key': 'fullname', 'asc': True},
              {'key': 'connected', 'asc': False}, {'key': 'projects', 'asc': False}, {'key': 'last_session', 'asc': False},
              {'key': 'labs', 'asc': True}, {'key': 'last_eval', 'asc': False}, {'key': 'role', 'asc': True},
              {'key': 'nonsense', 'asc': True}],
    'live': [
        {'login': 'alice', 'web': 0, 'gui': [], 'projects': 2, 'open': True, 'since': 900, 'fullname': 'Alice M',
         'group': '1A', 'role': 'instructor', 'groups': ['department:1A']},
        {'login': 'carol', 'web': 1, 'gui': [], 'projects': 0, 'open': True, 'since': 990, 'fullname': 'Carol Leroy',
         'group': '2B', 'role': 'student', 'groups': []},
        {'login': 'erin', 'web': 1, 'gui': [], 'projects': 0, 'open': True, 'since': 995, 'fullname': 'Erin', 'group': '',
         'role': 'student', 'groups': [], 'labs': None, 'last_session': None, 'last_eval': None},
    ],
    'searches': ['', '?user=amartin&tab=evaluations&lab=sre/dhcp.py', '?user=a%20b&tab=nope',
                 '?q=ali+1a&group=1A&show=all&role=student&sort=labs&asc=1',
                 '?group=&show=everything&role=root&sort=nope&asc=1',
                 '?group=custom:TP%20lundi&user=bob&tab=connections&lab=x'],
    'labs': [{'canonical_lab': 'sre/dns.py', 'lab': 'sre/dns.py', 'evaluations': 2, 'projects': 1, 'first': 10,
              'last': {'id': 4}, 'best': {'id': 3}, 'exam': True},
             {'canonical_lab': 'sre/dhcp.py', 'lab': 'sre/dhcp.py', 'evaluations': 3, 'projects': 2, 'first': 5,
              'last': {'id': 9}, 'best': None, 'exam': False}],
    'projects': [{'running_lab_name': '1@@@sre@dhcp.py@@@alice', 'lab_name': 'sre@dhcp.py', 'exam': False},
                 {'running_lab_name': '2@@@sre@dhcp.py@@@alice', 'lab_name': 'sre@dhcp.py'},
                 {'running_lab_name': '3@@@sre@vlan.py@@@alice', 'lab_name': 'sre@vlan.py', 'exam': True}],
}
USERS_MODEL_DEFAULT_STATE = {'user': None, 'tab': 'overview', 'lab': '', 'filter': '', 'group': None, 'show': 'seen',
                             'role': '', 'sortKey': 'seen', 'sortAsc': False}
USERS_MODEL_OUT = {
    'logins': [True, True, False, False, False, True, False, False],
    # a browser showing a page, or a local GUI; a session open alone is not "connected"
    'connected': [True, True, False, False, False],
    # who is there now (connected, a session open) was seen now; else the last session or evaluation
    'lastSeen': [1000, 1000, 900, 1000, 0],
    'haystack': 'alice alice martin 1a 1a tp lundi',
    'filtered': [['alice', 'bob', 'carol', 'prof', 'dave'], ['alice'], ['alice', 'bob'], ['alice'], ['alice'], [],
                 ['alice', 'bob'], ['prof'], ['carol', 'dave'], ['alice', 'bob', 'carol', 'prof', 'dave'], []],
    'sorted': [['alice', 'bob', 'prof', 'carol', 'dave'],              # the connected ones, then the last seen
               ['alice', 'bob', 'carol', 'dave', 'prof'], ['prof', 'dave', 'carol', 'bob', 'alice'],
               ['dave', 'alice', 'bob', 'carol', 'prof'],              # no name is the smallest
               ['alice', 'bob', 'carol', 'dave', 'prof'],              # the browsers count before a local GUI
               ['prof', 'alice', 'bob', 'carol', 'dave'],
               ['alice', 'prof', 'bob', 'carol', 'dave'],              # a session still open is not ended yet
               ['dave', 'prof', 'bob', 'carol', 'alice'],              # no archives known, then no lab
               ['carol', 'alice', 'bob', 'dave', 'prof'], ['carol', 'dave', 'prof', 'alice', 'bob'],
               ['alice', 'bob', 'prof', 'carol', 'dave']],
    # two logins a language takes for one word: their order never depends on the order they came in
    'sameWord': [[['alice', 'Bob', 'bob'], ['alice', 'Bob', 'bob'], ['Bob', 'bob', 'alice'], ['alice', 'Bob', 'bob']]] * 2,
    'ascendingFirst': ['login', 'fullname', 'group', 'role'],
    # after a poll: the live columns replaced (nothing for who the poll does not name), the name the
    # list had kept, the newest role, the groups the poll tells when it tells some; a new login marked
    'live': [['alice', 0, [], 2, True, 900, 'Alice Martin', 'instructor', ['department:1A'], False, 800],
             ['bob', 0, [], 0, False, None, 'Bob Dupont', 'student', ['department:1A'], False, 600],
             ['carol', 1, [], 0, True, 990, 'Carol Leroy', 'student', ['department:2B'], False, 900],
             ['prof', 0, [], 0, False, None, 'Pr. Of', 'instructor', [], False, None],
             ['dave', 0, [], 0, False, None, '', '', ['department:2B'], False, None],
             ['erin', 1, [], 0, True, 995, 'Erin', 'student', [], True, None]],
    'liveConnected': ['carol', 'erin'],
    'appeared': ['erin'],
    'states': [USERS_MODEL_DEFAULT_STATE,
               {**USERS_MODEL_DEFAULT_STATE, 'user': 'amartin', 'tab': 'evaluations', 'lab': 'sre/dhcp.py'},
               USERS_MODEL_DEFAULT_STATE,                               # a user that is no login, a tab that is none
               {**USERS_MODEL_DEFAULT_STATE, 'filter': 'ali 1a', 'group': 'department:1A', 'show': 'all',
                'role': 'student', 'sortKey': 'labs', 'sortAsc': True},
               {**USERS_MODEL_DEFAULT_STATE, 'group': '', 'sortAsc': True},
               {**USERS_MODEL_DEFAULT_STATE, 'user': 'bob', 'tab': 'connections', 'lab': 'x', 'group': 'custom:TP lundi'}],
    # the defaults are not written; the lab only with the Evaluations tab
    'searches': ['', '?user=amartin&tab=evaluations&lab=sre%2Fdhcp.py', '',
                 '?q=ali+1a&group=department%3A1A&show=all&role=student&sort=labs&asc=1', '?group=',
                 '?user=bob&tab=connections&group=custom%3ATP+lundi'],
    'neighbours': [{'index': 0, 'total': 5, 'previous': None, 'next': 'bob'},
                   {'index': 2, 'total': 5, 'previous': 'bob', 'next': 'prof'},
                   {'index': 4, 'total': 5, 'previous': 'prof', 'next': None},
                   {'index': -1, 'total': 5, 'previous': None, 'next': None}],
    'labPaths': ['sre/dhcp.py', 'a/b/c.py', '', ''],
    # the labs evaluated in the order given, each with its running projects, then a lab that only runs
    'labRows': [['sre/dns.py', 'sre/dns.py', 0, 1, 2, 10, 4, 3, True, True],
                ['sre/dhcp.py', 'sre/dhcp.py', 2, 2, 3, 5, 9, None, False, True],
                ['sre/vlan.py', 'sre/vlan.py', 1, 0, 0, None, None, None, True, False]],
    'periods': [395200, -1592000, -6776000, -30536000, -1592000, -1592000],
}


class TestUsersModel:
    """users_model.js (the list of the Users page as data, the address of the page, the labs of a
    user) run by the ``js`` runtime, skipped without one."""

    def test_the_list_the_address_and_the_labs(self, tmp_path, js):
        runner = js_project(tmp_path, USERS_MODEL_RUNNER, 'users_model.js', 'groups_model.js', 'table_sort.js', 'i18n.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps(USERS_MODEL_IN)))
        for key, expected in USERS_MODEL_OUT.items():
            assert out[key] == expected, key
        assert sorted(out) == sorted(USERS_MODEL_OUT)


class TestGroupsModel:
    """groups_model.js (the keys of the user groups shared by the Groups, Watch and project pages)
    run by the ``js`` runtime, skipped without one."""

    def test_keys_and_matching(self, tmp_path, js):
        runner = js_project(tmp_path, GROUPS_MODEL_RUNNER, 'groups_model.js', 'i18n.js')
        assert json.loads(js.run(tmp_path, runner, json.dumps(GROUPS_MODEL_ROWS))) == GROUPS_MODEL_OUT


LAB_KEY_RUNNER = """\
import {labKey} from './lab_key.js';

process.stdout.write(JSON.stringify(JSON.parse(process.argv[2]).map(labKey)));
"""


class TestLabKey:
    """lab_key.js: the key the Watch and Archives summaries group the projects of a lab by (the
    file really run, else the lab name of the row), run by the ``js`` runtime, skipped without one."""

    def test_fallbacks(self, tmp_path, js):
        runner = js_project(tmp_path, LAB_KEY_RUNNER, 'lab_key.js')
        rows = [{'canonical_lab': 'sre@dns1.py', 'lab_name': 's3@r306@dns1.py'},     # a Watch row
                {'lab_name': 's3@r306@dns1.py'},                                     # an older agent
                {'canonical_lab': 'sre/dns1.py', 'lab': 's3/r306/dns1.py'},          # an archives row
                {'lab': 's3/r306/dns1.py'}, {'canonical_lab': ''}, {}, None]
        assert json.loads(js.run(tmp_path, runner, json.dumps(rows))) == \
            ['sre@dns1.py', 's3@r306@dns1.py', 'sre/dns1.py', 's3/r306/dns1.py', '', '', '']


ARCHIVE_FILE_VIEW_RUNNER = """\
import {answerText, codeKind, commandCount, formatSize, pretty, splitAnswers, testGroups} from './archive_file_view.js';

const input = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  kinds: input.codes.map(codeKind),
  sizes: input.sizes.map(formatSize),
  groups: testGroups(input.tests).map((g) => [g.machine, g.step, g.commands.length, g.failed]),
  count: commandCount(input.tests),
  nothing: [testGroups(null), commandCount(undefined), splitAnswers(null), pretty(undefined)],
  split: splitAnswers(input.answers),
  texts: input.values.map(answerText),
}));
"""


class TestArchiveFileView:
    """archive_file_view.js: what the dialog of an archive file shows of the sections the portal
    answers (the fields of ``sre cat``), computed without the page; run by the ``js`` runtime."""

    def test_sections(self, tmp_path, js):
        runner = js_project(tmp_path, ARCHIVE_FILE_VIEW_RUNNER, 'archive_file_view.js')
        tests = [{'machine': 'pc1', 'step': 1, 'commands': [{'command': 'true', 'code': 0}]},
                 {'machine': 'r1', 'step': 2, 'commands': [{'command': 'a', 'code': 0}, {'command': 'b', 'code': 3},
                                                           {'command': 'c', 'code': -1}]},
                 {'machine': 7, 'step': 1}]
        answers = {'cfc14058': '{"vlan": 10, "trunk": true}', 'hostname': 'a12', 'e8773696': 'a text\nof two lines',
                   'login': 'bob', 'exam_duration': 3600, 'client': 'web', 'odd': '{not json'}
        out = json.loads(js.run(tmp_path, runner, json.dumps({
            'codes': [0, 1, 255, -1, -2, None, '0'], 'sizes': [0, 512, 1024, 14000, 2400000, -1, 'x'],
            'tests': tests, 'answers': answers, 'values': ['plain', ' [1, 2] ', {'a': 1}, None, 12]})))
        assert out['kinds'] == ['ok', 'error', 'error', 'timeout', 'unknown', 'unknown', 'unknown']
        assert out['sizes'] == ['0 B', '512 B', '1 KB', '14 KB', '2.3 MB', '', '']
        assert out['groups'] == [['pc1', 1, 1, 0], ['r1', 2, 3, 2], ['7', 1, 0, 0]] and out['count'] == 4
        assert out['nothing'] == [[], 0, {'metadata': [], 'answers': []}, 'null']
        # the metadata present in the order of the dialog, then the answers in the order of the
        # file: the answer of a form indented, a text as typed, a broken one as it is
        assert out['split']['metadata'] == [['login', 'bob'], ['hostname', 'a12'], ['client', 'web'],
                                            ['exam_duration', '3600']]
        assert out['split']['answers'] == [['cfc14058', '{\n  "vlan": 10,\n  "trunk": true\n}'],
                                           ['e8773696', 'a text\nof two lines'], ['odd', '{not json']]
        assert out['texts'] == ['plain', '[\n  1,\n  2\n]', '{\n  "a": 1\n}', 'null', '12']


LAB_COSTS_RUNNER = """\
import {costCells, costColumns, costRowOf, costNote, costPair, sourceLabel} from './lab_costs.js';

const input = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  cells: input.rows.map(costCells),
  found: input.labs.map((lab) => costRowOf(input.costs, lab)),
  shown: input.labs.map((lab) => costCells(costRowOf(input.costs, lab))),
  nothing: [costRowOf(null, 'x.py'), costCells(costRowOf({}, 'x.py'))],
  notes: input.answers.map(costNote),
  pairs: input.pairs.map(costPair),
  sources: input.sources.map(sourceLabel),
  columns: costColumns().map((column) => [column.title, column.numeric, typeof column.tip === 'string' && column.tip !== '']),
}));
"""


PLACEMENT_RUNNER = """\
import {enginesOf, acceptedBy, hostFits, engineOffered} from './placement.js';

const input = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  engines: input.pools.map(enginesOf),
  accepted: input.labs.map(acceptedBy),
  fits: input.fits.map(([row, accepted, engine]) => hostFits(row, accepted, engine)),
  offered: input.offered.map(([engine, row, accepted, rows]) => engineOffered(engine, row, accepted, rows)),
}));
"""


POOL_GROUPS_RUNNER = """\
import {entriesOf, usersText, unknownGroups, missingHosts, ofHost, hostFlag, hostLines, hostDetail}
  from './pool_groups_model.js';

const input = JSON.parse(process.argv[2]);
const entries = entriesOf(input.answer);
process.stdout.write(JSON.stringify({
  entries,
  nothing: input.nothing.map(entriesOf),
  users: entries.map(usersText),
  unknown: entries.map((entry) => unknownGroups(entry, input.catalog)),
  unknownWithoutCatalog: entries.map((entry) => [unknownGroups(entry, []), unknownGroups(entry, null)]),
  missing: entries.map((entry) => missingHosts(entry, input.rows)),
  ofHost: input.rows.map((row) => ofHost(entries, row.name).map((entry) => entry.id)),
  flags: input.rows.map(hostFlag),
  lines: input.rows.map((row) => hostLines(entries, row)),
  details: input.rows.map(hostDetail),
  odd: [hostFlag(null), hostFlag({}), hostLines(entries, null), hostDetail(undefined), ofHost(null, 'a01')],
}));
"""


class TestPoolGroupsModel:
    """pool_groups_model.js: what the Pool page says of the hosts associated with users and user
    groups (the Group priority… button): the cells of its dialog, the flag of a host and the
    lines of its tooltip, the word of the Host select of the Open page; run by the ``js``
    runtime, skipped without one."""

    def test_texts_of_the_associations(self, tmp_path, js):
        runner = js_project(tmp_path, POOL_GROUPS_RUNNER, 'pool_groups_model.js', 'groups_model.js', 'i18n.js')
        first = {'id': '3f332635', 'logins': ['carol', 'bob'], 'groups': ['custom:TP lundi', 'department:info1'],
                 'hosts': ['a01', 'a02'], 'restricted': False, 'created_by': 'prof', 'created_at': 1796400000.5}
        second = {'id': '0a1b2c3d', 'logins': [], 'groups': ['info2'], 'hosts': ['a02', 'gone'], 'restricted': True,
                  'created_by': '', 'created_at': 1796400100}
        answer = {'group_priorities': [
            first, second,
            # what is no association of the portal: dropped, or read with what it has
            None, 'text', {'logins': ['x']}, {'id': ''}, {'id': 7},
            {'id': 'ffffffff', 'logins': 'bob', 'groups': [3, '', 'department:x'], 'hosts': None,
             'restricted': 'yes', 'created_by': 5, 'created_at': 'now'}]}
        rows = [{'name': 'a01', 'group_priority': ['3f332635'], 'group_restricted': False},
                {'name': 'a02', 'group_priority': ['3f332635', '0a1b2c3d'], 'group_restricted': True},
                {'name': 'a03', 'group_priority': [], 'group_restricted': False},
                {'name': 'old'}]                # a portal that says nothing of them
        catalog = [{'key': 'department:info1', 'kind': 'department', 'name': 'info1'},
                   {'key': 'department:info2', 'kind': 'department', 'name': 'info2'}]
        out = json.loads(js.run(tmp_path, runner, json.dumps({
            'answer': answer, 'rows': rows, 'catalog': catalog,
            'nothing': [None, {}, {'group_priorities': 'x'}, [first]]})))
        third = {'id': 'ffffffff', 'logins': [], 'groups': ['department:x'], 'hosts': [], 'restricted': False,
                 'created_by': '', 'created_at': 0}
        assert out['entries'] == [first, second, third]
        assert out['nothing'] == [[], [], [], []]
        # the names of the user groups, then the logins, as they were given
        assert out['users'] == ['TP lundi, info1, carol, bob', 'info2', 'x']
        # a group the Groups page does not list (a bare name is a key no catalog has: the portal
        # writes canonical keys); nothing can be said while no group is known
        assert out['unknown'] == [['custom:TP lundi'], ['info2'], ['department:x']]
        assert out['unknownWithoutCatalog'] == [[[], []], [[], []], [[], []]]
        assert out['missing'] == [[], ['gone'], []]
        assert out['ofHost'] == [['3f332635'], ['3f332635', '0a1b2c3d'], [], []]
        assert out['flags'] == ['group priority', 'reserved for groups', '', '']
        # one line per association of the host; on a reserved host every one of them names users it takes
        assert out['lines'] == [['first for: TP lundi, info1, carol, bob'],
                                ['reserved for: TP lundi, info1, carol, bob', 'reserved for: info2'], [], []]
        assert out['details'] == ['', 'reserved for user groups', '', '']
        assert out['odd'] == ['', '', [], '', []]


class TestPlacement:
    """The pure helpers of placement.js: what the Host and Engine selects of the Open page offer
    an instructor for the selected lab, by the rule of the placement of the portal
    (``Pool._engines_fit``); run by the ``js`` runtime, skipped without one."""

    def test_hosts_and_engines_offered(self, tmp_path, js):
        runner = js_project(tmp_path, PLACEMENT_RUNNER, 'placement.js')
        kathara, both, untold = {'engines': ['kathara']}, {'engines': ['podman', 'kathara']}, {'name': 'old'}
        out = json.loads(js.run(tmp_path, runner, json.dumps({
            'pools': [[kathara, both, untold], [kathara], [untold, {'engines': 'podman'}, None], None],
            'labs': [{'engines': ['kathara']}, {'engines': []}, {}, {'engines': 'kathara'}, None],
            'fits': [
                [both, None, ''], [both, ['kathara'], ''], [both, ['kathara'], 'kathara'], [both, ['kathara'], 'podman'],
                [kathara, None, 'podman'], [kathara, ['podman'], ''], [kathara, ['podman', 'kathara'], None],
                [untold, ['podman'], ''], [untold, None, 'podman'], [untold, ['kathara'], 'podman'],
            ],
            'offered': [
                ['podman', None, None, [kathara, both]], ['podman', None, None, [kathara]],
                ['podman', None, ['kathara'], [kathara, both]], ['kathara', None, ['kathara'], [kathara, both]],
                ['podman', kathara, None, [kathara, both]], ['podman', both, None, [kathara, both]],
                ['podman', untold, None, [kathara]], ['kathara', untold, ['podman'], [kathara]],
            ]})))
        assert out['engines'] == [['kathara', 'podman'], ['kathara'], [], []]      # each once, in the order met
        assert out['accepted'] == [['kathara'], None, None, None, None]            # null: every engine
        assert out['fits'] == [True, True, True, False,
                               False, False, True,
                               True, True, False]      # a host that tells no engine is never left out for its own
        assert out['offered'] == [True, False, False, True, False, True, True, False]


LAB_COSTS_ENGINES_RUNNER = """\
import {costRowOf, costCells, engineOf, hasEngineRows, sourceLabel, sourceTip} from './lab_costs.js';

const input = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  found: input.labs.map((lab) => costRowOf(input.costs, lab)),
  engines: input.costs.labs.map(engineOf),
  mixed: [hasEngineRows(input.costs), hasEngineRows(input.one), hasEngineRows({}), hasEngineRows(null)],
  cells: input.costs.labs.map(costCells),
  label: [sourceLabel('lab'), sourceLabel('measured')],
  tips: [sourceTip('lab') !== '', sourceTip('measured'), sourceTip(undefined)],
}));
"""


class TestLabCostsPerEngine:
    """The rows of one engine of a lab (a pool that measured projects with two container
    engines): only the costs table shows them; the columns beside the labs of the tree keep the
    row of the lab itself."""

    def test_the_row_of_a_lab_is_never_the_one_of_an_engine(self, tmp_path, js):
        runner = js_project(tmp_path, LAB_COSTS_ENGINES_RUNNER, 'lab_costs.js', 'i18n.js')
        whole = {'lab': 'sre/dhcp.py', 'title': None, 'weight': 15, 'containers': 12, 'mem_mb': 301.0, 'cpu': 0.02,
                 'samples': 6, 'source': 'measured'}
        kathara = {**whole, 'engine': 'kathara', 'mem_mb': 106.0, 'cpu': 0.01, 'samples': 3}
        podman = {**whole, 'engine': 'podman', 'samples': 3, 'source': 'lab'}
        # the rows of the engines first: the row of the lab is found all the same
        costs = {'default': {'mem_mb': 512.0, 'cpu': 0.2}, 'labs': [kathara, podman, whole]}
        out = json.loads(js.run(tmp_path, runner, json.dumps({
            'costs': costs, 'one': {'labs': [whole]}, 'labs': ['sre/dhcp.py', 'sre/new.py']})))
        assert out['found'][0] == whole and out['found'][1]['source'] == 'default'
        assert out['engines'] == ['kathara', 'podman', ''] and out['mixed'] == [True, False, False, False]
        assert out['cells'][0] == ['15', '12', '106 MiB', '0.010', '3', 'measured']
        assert out['cells'][1][-1] == 'as the lab' and out['label'] == ['as the lab', 'measured']
        assert out['tips'] == [True, '', '']


class TestLabCosts:
    """The pure helpers of lab_costs.js, the one definition of what the Open page shows an
    instructor of ``GET /api/pool/costs``, in the columns beside the labs of the tree and in the
    costs table: the six columns, the six texts of a lab, the row of a lab the pool knows nothing
    of (the default cost), the note above; run by the ``js`` runtime, skipped without one."""

    def test_cells_rows_and_note(self, tmp_path, js):
        runner = js_project(tmp_path, LAB_COSTS_RUNNER, 'lab_costs.js', 'i18n.js')
        measured = {'lab': 'sre/ospf.py', 'title': {'en': 'OSPF'}, 'weight': 78, 'containers': 13, 'mem_mb': 253.6,
                    'cpu': 0.0312, 'samples': 3, 'source': 'measured'}
        declared = {'lab': 'sre/dhcp.py', 'title': None, 'weight': 4.5, 'containers': None, 'mem_mb': 22.5,
                    'cpu': 0.01, 'samples': 0, 'source': 'declared'}
        costs = {'default': {'mem_mb': 512.0, 'cpu': 0.2}, 'weight_unit': {'mem_mb': 5.0, 'cpu': 0.001},
                 'measured_unit': None, 'error': '', 'labs': [declared, measured, None, 'junk']}
        hostile = {'lab': 'x.py', 'weight': '12', 'containers': True, 'mem_mb': None, 'cpu': 'NaN', 'samples': [],
                   'source': '<b>'}
        out = json.loads(js.run(tmp_path, runner, json.dumps({
            'rows': [measured, declared, hostile, {}, None],
            'labs': ['sre/ospf.py', 'sre/dhcp.py', 'sre/new.py'],
            'costs': costs,
            'answers': [costs, dict(costs, measured_unit={'mem_mb': 3.9, 'cpu': 0.0004}, error='Read-only file system'),
                        {}, None],
            'pairs': [{'mem_mb': 16, 'cpu': 0.005}, {'mem_mb': '16', 'cpu': 0.005}, None],
            'sources': ['measured', 'declared', 'default', 'toString', '', None]})))
        # weight, containers, memory (whole MiB), CPU (three decimals), measured projects, source
        assert out['cells'] == [['78', '13', '254 MiB', '0.031', '3', 'measured'],
                                ['4.5', '', '23 MiB', '0.010', '0', 'declared'],
                                ['', '', '', '', '', '<b>'],             # no figure but a finite number
                                ['', '', '', '', '', ''], ['', '', '', '', '', '']]
        # the row of the answer, else the default cost: what the placement counts for a lab never seen
        assert out['found'] == [measured, declared, {'lab': 'sre/new.py', 'title': None, 'weight': None,
                                                     'containers': None, 'mem_mb': 512.0, 'cpu': 0.2, 'samples': 0,
                                                     'source': 'default'}]
        assert out['shown'][2] == ['', '', '512 MiB', '0.200', '0', 'default']
        # no answer, or one without a default: a default row without figures
        assert out['nothing'][0]['source'] == 'default' and 'mem_mb' not in out['nothing'][0]
        assert out['nothing'][1] == ['', '', '', '', '0', 'default']
        assert out['notes'] == [
            ['a lab never seen, without weight: 512 MiB, 0.2 core', 'one unit of weight: 5 MiB, 0.001 core'],
            ['a lab never seen, without weight: 512 MiB, 0.2 core', 'one unit of weight: 5 MiB, 0.001 core',
             'measured on this pool: 3.9 MiB, 0.0004 core', 'the costs are NOT saved: Read-only file system'],
            ['a lab never seen, without weight: ?', 'one unit of weight: ?'],
            ['a lab never seen, without weight: ?', 'one unit of weight: ?']]
        assert out['pairs'] == ['16 MiB, 0.005 core', '?', '?']
        assert out['sources'] == ['measured', 'declared', 'default', 'toString', '', '']   # never an inherited property
        # the six columns, in the order of the cells: every one with a tooltip, the last one alone is text
        assert out['columns'] == [['Weight', True, True], ['Containers', True, True], ['Memory', True, True],
                                  ['CPU', True, True], ['Measured projects', True, True], ['Source', False, True]]

    def test_one_definition_for_both_displays(self):
        """The columns of the tree (open.js) and the costs table (lab_costs_dialog.js) take their
        titles and their texts from lab_costs.js: neither names a column nor formats a cost itself."""
        for name in ('open.js', 'lab_costs_dialog.js'):
            source = (JS / name).read_text(encoding='utf-8')
            assert "from './lab_costs.js'" in source and 'costCells(' in source and 'costColumns(' in source, name
            assert "_('measured')" not in source and "_('{n} MiB')" not in source and "_('Weight')" not in source, name
        assert "createCostsDialog" in (JS / 'open.js').read_text(encoding='utf-8')


WATCH_CLIENTS_RUNNER = """\
import {pageLabel, pageNote, browserText, clientHaystack} from './watch_clients.js';

const input = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  labels: input.pages.map(pageLabel),
  notes: input.pages.map(pageNote),
  browsers: input.rows.map(browserText),
  haystacks: input.rows.map(clientHaystack),
}));
"""


CREATION_RUNNER = """\
class Element {
  constructor() { this.attributes = {}; this.textContent = ''; this.hidden = false; this.dataset = {}; }
  append() {}
  addEventListener() {}
  setAttribute(name, value) { this.attributes[name] = value; }
  removeAttribute(name) { delete this[name]; }
}
globalThis.document = {createElement: () => new Element(), documentElement: new Element(),
                       querySelector: () => null, getElementById: () => null};
const {ProgressBox} = await import('./creation.js');
const box = new ProgressBox(new Element());
box.start('Starting…');
const seen = [];
for (const event of JSON.parse(process.argv[2])) {
  box.handleEvent(event);
  seen.push([box.label.textContent, box.bar.value === undefined ? null : box.bar.value]);
}
process.stdout.write(JSON.stringify(seen));
"""


class TestCreationProgress:
    """``ProgressBox`` of creation.js: what the page says while `sre start` runs."""

    def test_the_images_are_looked_for_then_downloaded(self, tmp_path, js):
        runner = js_project(tmp_path, CREATION_RUNNER, 'creation.js', 'api.js', 'ui.js', 'i18n.js', 'form.js')
        events = [{'phase': 'pull', 'status': 'downloading', 'overall_percent': 40},
                  {'phase': 'pull', 'status': 'search', 'image': 'x/y:1'},
                  {'phase': 'pull', 'status': 'of a later sre'},
                  {'phase': 'pull', 'status': 'start'}, {'phase': 'pull', 'status': 'end'}]
        assert json.loads(js.run(tmp_path, runner, json.dumps(events))) == [
            ['Downloading images: 40%', 40], ['Looking for the images on this host…', None],
            ['Looking for the images on this host…', None], ['Downloading images…', None], ['Images ready.', 100]]


class TestWatchClients:
    """The pure helpers of watch_clients.js (the Clients view of the Watch page): what a page of
    a browser is called, the browser text, the words the text filter searches; run by the ``js``
    runtime, skipped without one."""

    def test_labels_and_filter_words(self, tmp_path, js):
        runner = js_project(tmp_path, WATCH_CLIENTS_RUNNER, 'watch_clients.js', 'i18n.js', 'ui.js', 'creation.js',
                            'api.js', 'form.js', 'table_sort.js', 'groups_model.js')
        rln = '20261118091203@@@s3@r306@dhcp.py@@@alice'
        pages = [{'path': '/projects/a01/x', 'host': 'a01', 'rln': rln},        # a project page: lab (owner)
                 {'path': '/watch', 'host': None, 'rln': None}, {'path': '/open'},
                 {'path': '/projects/a01/x', 'host': 'a01', 'rln': 'broken'},    # no running lab name: the path
                 {'path': '/projects/a01/x', 'host': '', 'rln': rln}, {}, None,
                 # a tab left open on a project that is gone
                 {'path': '/projects/a01/x', 'host': 'a01', 'rln': rln, 'state': 'closed'},
                 {'path': '/projects/a16/x', 'host': 'a16', 'rln': rln, 'state': 'host_off'},
                 {'path': '/projects/a01/x', 'host': 'a01', 'rln': rln, 'state': 'later'}]
        rows = [{'login': 'alice', 'fullname': 'Alice Liddell', 'group': 'INFO1', 'groups': ['custom:tp1'],
                 'role': 'student', 'browser': 'Firefox', 'version': '131', 'system': 'Linux', 'addrs': ['10.0.1.7'],
                 'pages': pages[:2]},
                {'host': 'z02', 'login': 'bob', 'fullname': '', 'group': ''},    # a local GUI row
                {'login': 'carol', 'browser': 'Chrome', 'version': ''}, {'login': 'dave', 'browser': '', 'version': '9'},
                {'login': 'erin', 'pages': pages[7:9]}]
        out = json.loads(js.run(tmp_path, runner, json.dumps({'pages': pages, 'rows': rows})))
        assert out['labels'] == ['s3/r306/dhcp.py (alice)', '/watch', '/open', '/projects/a01/x', '/projects/a01/x', '', '',
                                 *['s3/r306/dhcp.py (alice)'] * 3]
        assert out['notes'] == [''] * 7 + ['closed', 'a16 is off', '']
        assert out['browsers'] == ['Firefox 131', '', 'Chrome', '', '']
        assert out['haystacks'] == [
            'alice alice liddell info1 tp1 info1 student firefox 131 linux 10.0.1.7 s3/r306/dhcp.py (alice) /watch',
            'z02 bob', 'carol chrome', 'dave',
            'erin s3/r306/dhcp.py (alice) closed s3/r306/dhcp.py (alice) a16 is off']


EXAMS_FORM_RUNNER = """\
import {toLocalInput, fromLocalInput, labsText, labLabel, hostGroup, groupHosts, hostsText,
        memberGroups} from './exams_form.js';

const epochs = JSON.parse(process.argv[2]);
const room = ['z10', 'z02', 'a01', 'z01', 'pc-a-2', 'pc-a-10', 'srv', 'z02'];
const members = [
  {login: 'carol', group: 'INFO2', groups: ['department:INFO2', 'custom:tp1', 'directory:sre']},
  {login: 'alice', group: 'INFO1', groups: ['department:INFO1', 'directory:sre', 'custom:tp1']},
  {login: 'bob', group: 'INFO1'},                       // an older portal: the department alone
  {login: 'dave', group: '', groups: ['INFO2']},        // a bare key is a department
  {login: 'erin', group: '', groups: []}, {login: '', group: 'INFO1'}, null];
process.stdout.write(JSON.stringify({
  memberGroups: memberGroups(members), noGroups: [memberGroups([]), memberGroups(null), memberGroups([{login: 'erin'}])],
  roundTrip: epochs.map((e) => fromLocalInput(toLocalInput(e))),
  shape: epochs.map((e) => /^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}$/.test(toLocalInput(e))),
  empty: [toLocalInput(null), toLocalInput('x'), fromLocalInput(''), fromLocalInput('nope')],
  labs: labsText([{lab: 'sre/dhcp.py', flavor: null}, {lab: 'sre/_EXAM_/x.py', flavor: 'hard'}]),
  labels: [labLabel({name: 'sre/dhcp.py', title: {en: 'DHCP lab', fr: 'TP DHCP'}}), labLabel({name: 'sre/dhcp.py', title: null})],
  hostGroups: ['z01', 'pc-a-12', 'srv', '42', ''].map(hostGroup),
  grouped: groupHosts(room),
  hostsText: [hostsText(['z02', 'z01', 'a01']), hostsText(room), hostsText([]), hostsText(null)],
}));
"""


class TestExamsForm:
    """The conversions of exams_form.js (the datetime-local inputs of the exam form, the lab
    texts) run by the ``js`` runtime, skipped without one."""

    def test_conversions(self, tmp_path, js):
        runner = js_project(tmp_path, EXAMS_FORM_RUNNER,
                            'exams_form.js', 'i18n.js', 'ui.js', 'login_picker.js', 'api.js', 'groups_model.js')
        epochs = [1792999980, 1793005440, 0]      # whole minutes: the inputs carry no seconds
        out = json.loads(js.run(tmp_path, runner, json.dumps(epochs)))
        assert out['roundTrip'] == epochs and out['shape'] == [True, True, True]
        assert out['empty'] == ['', '', None, None]
        assert out['labs'] == 'sre/dhcp.py, sre/_EXAM_/x.py:hard'
        assert out['labels'] == ['DHCP lab', 'sre/dhcp']
        # the machines of the exam form: grouped by the name without its final digits (the rooms
        # of a site), the groups and their machines in natural order, a machine listed once
        assert out['hostGroups'] == ['z', 'pc-a-', 'srv', '42', '']
        assert out['grouped'] == [{'group': 'a', 'names': ['a01']}, {'group': 'pc-a-', 'names': ['pc-a-2', 'pc-a-10']},
                                  {'group': 'srv', 'names': ['srv']}, {'group': 'z', 'names': ['z01', 'z02', 'z10']}]
        assert out['hostsText'] == ['a01, z01, z02', 'a* (1), pc-a-* (2), srv* (1), z* (3)', '', '']
        # the groups of the members of an exam (Select group…): by kind then name, each with the
        # logins of its members; the department of a row counts with or without its `groups`
        assert out['memberGroups'] == [
            {'key': 'department:INFO1', 'kind': 'department', 'name': 'INFO1', 'members': 2, 'logins': ['alice', 'bob']},
            {'key': 'department:INFO2', 'kind': 'department', 'name': 'INFO2', 'members': 2, 'logins': ['carol', 'dave']},
            {'key': 'directory:sre', 'kind': 'directory', 'name': 'sre', 'members': 2, 'logins': ['alice', 'carol']},
            {'key': 'custom:tp1', 'kind': 'custom', 'name': 'tp1', 'members': 2, 'logins': ['alice', 'carol']}]
        assert out['noGroups'] == [[], [], []]


WEBCONF_MODEL_RUNNER = """\
import * as M from './webconf_model.js';

const push = {t: 'webconf', id: 'r1', name: 'Salle 1', owner: {login: 'prof', fullname: 'Pr. Of'}, role: 'viewer',
              join_url: '/api/webconfs/r1/join'};
const room = M.roomOf(push);
const bad = [M.roomOf(null), M.roomOf({t: 'webconf', id: 'r1'}), M.roomOf({id: 'r1', join_url: 'https://evil/join'}),
             M.roomOf({id: '', join_url: '/api/webconfs/x/join'})];
const s0 = M.nextState(null, {type: 'push', room, stored: null});
const again = M.nextState(s0, {type: 'push', room: {...room, name: 'Renamed'}, stored: null});
const stored = {id: 'r1', mode: 'tab', fractions: {x: 0.1, y: 0.2, w: 0.5, h: 0.4}};
const restored = M.nextState(null, {type: 'push', room, stored});
const otherStored = M.nextState(null, {type: 'push', room, stored: {...stored, id: 'r2'}});
const steps = [];
let s = s0;
for (const type of ['minimize', 'restore', 'dock', 'undock', 'full', 'window', 'leave', 'window', 'popout', 'left-page',
                    'window', 'minimize', 'dock', 'minimize', 'full', 'leave', 'leave', 'dock']) {
  s = M.nextState(s, {type});
  steps.push(s.mode);
}
const moved = M.nextState(s0, {type: 'moved', fractions: {x: 0.1, y: 0.1, w: 0.3, h: 0.3}});
const movedMinimized = M.nextState(M.nextState(s0, {type: 'minimize'}), {type: 'moved', fractions: {x: 0.1, y: 0.1, w: 0.3, h: 0.3}});
process.stdout.write(JSON.stringify({
  room, bad, s0, againName: again.name, againMode: again.mode, restoredMode: restored.mode,
  restoredFractions: restored.fractions, otherStoredMode: otherStored.mode, steps,
  movedFractions: moved.fractions, movedMinimizedFractions: movedMinimized.fractions,
  badMoveSame: M.nextState(s0, {type: 'moved', fractions: {x: 2, y: 0, w: 1, h: 1}}) === s0,
  ended: M.nextState(s0, {type: 'ended', id: 'r1'}), endedOtherSame: M.nextState(s0, {type: 'ended', id: 'r2'}) === s0,
  unknownSame: M.nextState(s0, {type: 'bogus'}) === s0, nullSame: M.nextState(s0, null) === s0,
  fromNothing: M.nextState(null, {type: 'dock'}),
  effective: [M.effectiveMode(restored, {hasTabHost: true}), M.effectiveMode(restored, {hasTabHost: false}),
              M.effectiveMode(s0, {}), M.effectiveMode(null, {})],
  parsed: [M.parseStored(null, 1000), M.parseStored('garbage', 1000),
           M.parseStored(JSON.stringify({id: 'r1', mode: 'flying', t: 900}), 1000),
           M.parseStored(JSON.stringify({id: 'r1', mode: 'window', t: 900, fractions: {x: 5}}), 1000),
           M.parseStored(JSON.stringify({id: 'r1', mode: 'tab', t: 1000 - M.STORED_MAX_AGE}), 1000),
           M.parseStored(JSON.stringify(M.storedOf(moved, 900)), 1000)],
  storedNull: M.storedOf(null, 1), storedOf: M.storedOf(moved, 42),
  sizes: [M.defaultWindowSize({width: 1600, height: 1000}), M.defaultWindowSize({width: 800, height: 600}),
          M.defaultWindowSize({width: 300, height: 200})],
  fractions: M.defaultWindowFractions({width: 1600, height: 1000}), noArea: M.defaultWindowFractions({width: 0, height: 0}),
  full: M.fullRect({width: 1280, height: 720}, 32), fullTiny: M.fullRect({width: 100, height: 10}, 32),
  live: M.MODES.map(M.isLive),
}));
"""


WEBCONF_PRIVATE_RUNNER = """\
import * as M from './webconf_model.js';

const who = {login: 'prof', fullname: 'Pr. Of'};
const classPush = {t: 'webconf', id: 'c1', name: 'Class', owner: who, role: 'viewer', join_url: '/api/webconfs/c1/join'};
const privatePush = {t: 'webconf', id: 'p1', name: 'Pr. Of – Alice A', owner: who, role: 'viewer',
                     join_url: '/api/webconfs/p1/join', kind: 'private', peer: who, tab: 'tab1'};
const room = M.roomOf(privatePush);
const classRoom = M.roomOf(classPush);
const f = {x: 0.1, y: 0.2, w: 0.5, h: 0.4};
const over = {};
for (const mode of M.MODES) {
  const s = M.nextState(null, {type: 'push', room, stored: {id: 'c1', mode, fractions: f}});
  over[mode] = {mode: s.mode, fractions: s.fractions, back: s.back};
}
const s1 = M.nextState(null, {type: 'push', room, stored: {id: 'c1', mode: 'tab', fractions: f}});
const stored1 = M.storedOf(s1, 900);
const parsed1 = M.parseStored(JSON.stringify(stored1), 1000);
const kept = M.backStored(parsed1);
const keptStored = M.parseStored(JSON.stringify(M.storedOf(kept, 950)), 1000);
const classState = M.nextState(null, {type: 'push', room: classRoom, stored: null});
const second = M.nextState(null, {type: 'push', room: {...room, id: 'p2'}, stored: parsed1});
const secondAlone = M.nextState(null, {type: 'push', room: {...room, id: 'p2'},
                                       stored: {id: 'p1', mode: 'full', fractions: null, kind: 'private'}});
const A = {held: true, visible: false, tab: 'a'};
const B = {held: false, visible: true, tab: 'z'};
const C = {held: false, visible: true, tab: 'b'};
const D = {held: false, visible: false, tab: 'zz'};
process.stdout.write(JSON.stringify({
  room, classRoom, noTab: M.roomOf({...privatePush, tab: 3, peer: null}),
  isPrivate: [M.isPrivate(room), M.isPrivate(classRoom), M.isPrivate(null), M.isPrivate(parsed1)],
  over, alone: M.nextState(null, {type: 'push', room, stored: null}), s1, stored1, parsed1,
  restored: M.nextState(null, {type: 'push', room, stored: parsed1}),
  kept, back: M.nextState(null, {type: 'push', room: classRoom, stored: keptStored}),
  missed: M.nextState(null, {type: 'push', room: classRoom, stored: parsed1}),
  second, secondAlone: {mode: secondAlone.mode, hasBack: 'back' in secondAlone},
  otherClass: M.nextState(null, {type: 'push', room: {...classRoom, id: 'c9'}, stored: parsed1}).mode,
  neverLeft: [M.nextState(s1, {type: 'leave'}) === s1, M.nextState(s1, {type: 'left-page'}) === s1],
  modes: [M.nextState(s1, {type: 'popout'}).mode, M.nextState(M.nextState(s1, {type: 'window'}), {type: 'minimize'}).mode,
          M.nextState(s1, {type: 'full'}).mode],
  parsedBad: [M.parseStored(JSON.stringify({...stored1, back: {id: 'c1', mode: 'flying'}}), 1000),
              M.parseStored(JSON.stringify({id: 'c1', mode: 'window', t: 900, back: {id: 'x', mode: 'tab'}}), 1000)],
  backs: [M.backStored(null), M.backStored(classState), M.backStored(s1)],
  ranks: [M.outranks(A, B), M.outranks(B, A), M.outranks(B, C), M.outranks(C, B), M.outranks(C, D), M.outranks(D, C),
          M.outranks(A, A), M.outranks(null, A), M.outranks(A, null), M.outranks(undefined, undefined)],
}));
"""


class TestWebconfModel:
    """The pure model of the web conference shown by a page (webconf_model.js: the room of a
    push, the modes and their transitions, the stored state, the default geometry), run by the
    ``js`` runtime, skipped without one."""

    def test_model(self, tmp_path, js):
        runner = js_project(tmp_path, WEBCONF_MODEL_RUNNER, 'webconf_model.js', 'terminal_windows.js', 'i18n.js', 'ui.js')
        out = json.loads(js.run(tmp_path, runner))
        room = {'id': 'r1', 'name': 'Salle 1', 'owner': {'login': 'prof', 'fullname': 'Pr. Of'}, 'role': 'viewer',
                'joinUrl': '/api/webconfs/r1/join'}
        assert out['room'] == room and out['bad'] == [None] * 4
        assert out['s0'] == {**room, 'mode': 'window', 'fractions': None}
        assert (out['againName'], out['againMode']) == ('Renamed', 'window')          # the same room: the mode kept
        assert out['restoredMode'] == 'tab' and out['restoredFractions'] == {'x': 0.1, 'y': 0.2, 'w': 0.5, 'h': 0.4}
        assert out['otherStoredMode'] == 'window'                                     # another room's state
        assert out['steps'] == ['minimized', 'window', 'tab', 'window', 'full', 'window', 'left', 'window', 'popout',
                                'left', 'window', 'minimized', 'tab', 'tab', 'full', 'left', 'left', 'left']
        assert out['movedFractions'] == {'x': 0.1, 'y': 0.1, 'w': 0.3, 'h': 0.3} and out['movedMinimizedFractions'] is None
        assert out['badMoveSame'] and out['endedOtherSame'] and out['unknownSame'] and out['nullSame']
        assert out['ended'] is None and out['fromNothing'] is None
        assert out['effective'] == ['tab', 'window', 'window', None]
        assert out['parsed'][:3] == [None, None, None]
        assert out['parsed'][3] == {'id': 'r1', 'mode': 'window', 'fractions': None}    # bad fractions dropped alone
        assert out['parsed'][4] is None                                                  # too old
        assert out['parsed'][5] == {'id': 'r1', 'mode': 'window', 'fractions': {'x': 0.1, 'y': 0.1, 'w': 0.3, 'h': 0.3}}
        assert out['storedNull'] is None
        assert out['storedOf'] == {'id': 'r1', 'mode': 'window', 'fractions': {'x': 0.1, 'y': 0.1, 'w': 0.3, 'h': 0.3}, 't': 42}
        assert out['sizes'] == [{'w': 640, 'h': 480}, {'w': 480, 'h': 360}, {'w': 320, 'h': 200}]
        assert out['fractions'] == {'x': 0.59, 'y': 0.504, 'w': 0.4, 'h': 0.48} and out['noArea'] is None
        assert out['full'] == {'x': 0, 'y': 32, 'w': 1280, 'h': 688} and out['fullTiny'] == {'x': 0, 'y': 32, 'w': 100, 'h': 0}
        assert out['live'] == [True, True, True, True, False, False]

    def test_private_conversation(self, tmp_path, js):
        """A private conversation takes the mode and the place of the conference it replaces and
        remembers them (``back``, stored too), so that the class conference comes back as it
        was; it is never left; the rank that settles two pages claiming a room at once."""
        runner = js_project(tmp_path, WEBCONF_PRIVATE_RUNNER, 'webconf_model.js', 'terminal_windows.js', 'i18n.js', 'ui.js')
        out = json.loads(js.run(tmp_path, runner))
        f = {'x': 0.1, 'y': 0.2, 'w': 0.5, 'h': 0.4}
        who = {'login': 'prof', 'fullname': 'Pr. Of'}
        room = {'id': 'p1', 'name': 'Pr. Of – Alice A', 'owner': who, 'role': 'viewer', 'joinUrl': '/api/webconfs/p1/join',
                'kind': 'private', 'peer': who, 'tab': 'tab1'}
        class_room = {'id': 'c1', 'name': 'Class', 'owner': who, 'role': 'viewer', 'joinUrl': '/api/webconfs/c1/join'}
        assert out['room'] == room and out['classRoom'] == class_room            # a class room carries no kind
        assert out['noTab']['peer'] == {'login': '', 'fullname': ''} and out['noTab']['tab'] == ''
        assert out['isPrivate'] == [True, False, False, True]
        # the mode taken from the conference replaced, and what comes back afterwards
        taken = {mode: (v['mode'], v['back']['mode']) for mode, v in out['over'].items()}
        assert taken == {'window': ('window', 'window'), 'minimized': ('window', 'minimized'), 'tab': ('tab', 'tab'),
                         'full': ('full', 'full'), 'popout': ('window', 'window'), 'left': ('window', 'left')}
        assert all(v['fractions'] == f and v['back'] == {'id': 'c1', 'mode': v['back']['mode'], 'fractions': f}
                   for v in out['over'].values())
        assert out['alone'] == {**room, 'mode': 'window', 'fractions': None}     # no conference before: no way back
        back = {'id': 'c1', 'mode': 'tab', 'fractions': f}
        assert out['s1'] == {**room, 'mode': 'tab', 'fractions': f, 'back': back}
        assert out['stored1'] == {'id': 'p1', 'mode': 'tab', 'fractions': f, 't': 900, 'kind': 'private', 'back': back}
        assert out['parsed1'] == {'id': 'p1', 'mode': 'tab', 'fractions': f, 'kind': 'private', 'back': back}
        assert out['restored'] == out['s1']                                      # the next page of the tab
        # the end: the storage is given the conference to come back to, which its push restores
        assert out['kept'] == back and out['back'] == {**class_room, 'mode': 'tab', 'fractions': f}
        assert out['missed'] == out['back']                                      # even when the end was missed
        assert (out['second']['id'], out['second']['mode'], out['second']['back']) == ('p2', 'tab', back)
        assert out['secondAlone'] == {'mode': 'full', 'hasBack': False}          # from a conversation without a way back
        assert out['otherClass'] == 'window'                                     # an unrelated room: a window
        assert out['neverLeft'] == [True, True] and out['modes'] == ['popout', 'minimized', 'full']
        assert out['parsedBad'][0] == {'id': 'p1', 'mode': 'tab', 'fractions': f, 'kind': 'private'}
        assert out['parsedBad'][1] == {'id': 'c1', 'mode': 'window', 'fractions': None}     # a class room has no way back
        assert out['backs'] == [None, None, back]
        assert out['ranks'] == [True, False, True, False, True, False, False, False, True, False]


TERMINAL_GEOMETRY_RUNNER = """\
import {clampRect, toFractions, toPixels, cascadePosition, defaultSize, parseFloating, CASCADE_WRAP} from './terminal_windows.js';

const area = {width: 1000, height: 800};
const rect = {x: 100, y: 50, w: 500, h: 400};
process.stdout.write(JSON.stringify({
  fractions: toFractions(rect, area),
  roundTrip: toPixels(toFractions(rect, area), area),
  pushedBack: clampRect({x: 900, y: 700, w: 500, h: 400}, area),
  shrunk: clampRect({x: 0, y: 0, w: 2000, h: 2000}, area),
  tiny: clampRect({x: 50, y: 50, w: 300, h: 200}, {width: 100, height: 100}),
  cascade: [0, 1, CASCADE_WRAP, CASCADE_WRAP + 1].map((i) => cascadePosition(i, area, {w: 300, h: 200})),
  parsed: [undefined, null, 'x', {x: 'a', y: 0, w: 0.5, h: 0.5}, {x: 0, y: 0, w: 0, h: 0.5}, {x: 1.5, y: 0, w: 0.5, h: 0.5},
           {x: 0, y: 0, w: 1, h: 1}, {x: 0.25, y: 0.5, w: 0.5, h: 0.25}].map(parseFloating),
  large: defaultSize(12, area),
  small: defaultSize(12, {width: 400, height: 300}),
  noArea: toFractions(rect, {width: 0, height: 0}),
}));
"""


class TestTerminalGeometry:
    """The pure helpers of terminal_windows.js (the floating terminal windows: a window kept
    inside the panes, its geometry as fractions of them for the spectators of a presentation, the
    cascade of the new windows, the default size of a font) run by the ``js`` runtime, skipped
    without one."""

    def test_geometry(self, tmp_path, js):
        runner = js_project(tmp_path, TERMINAL_GEOMETRY_RUNNER, 'terminal_windows.js', 'i18n.js', 'ui.js')
        out = json.loads(js.run(tmp_path, runner))
        assert out['fractions'] == {'x': 0.1, 'y': 0.0625, 'w': 0.5, 'h': 0.5}
        assert out['roundTrip'] == {'x': 100, 'y': 50, 'w': 500, 'h': 400}
        assert out['pushedBack'] == {'x': 500, 'y': 400, 'w': 500, 'h': 400}
        assert out['shrunk'] == {'x': 0, 'y': 0, 'w': 1000, 'h': 800}
        assert out['tiny'] == {'x': 0, 'y': 0, 'w': 240, 'h': 140}        # the minimums, at the corner
        assert out['cascade'] == [{'x': 16, 'y': 16, 'w': 300, 'h': 200}, {'x': 44, 'y': 44, 'w': 300, 'h': 200},
                                  {'x': 16, 'y': 16, 'w': 300, 'h': 200}, {'x': 44, 'y': 44, 'w': 300, 'h': 200}]
        assert out['parsed'] == [None] * 6 + [{'x': 0, 'y': 0, 'w': 1, 'h': 1}, {'x': 0.25, 'y': 0.5, 'w': 0.5, 'h': 0.25}]
        assert out['large'] == {'w': 596, 'h': 392}                          # 80 x 24 cells of a 12 px font
        assert out['small'] == {'w': 360, 'h': 270}                          # 90 % of a small area
        assert out['noArea'] is None


TABLE_SORT_RUNNER = """\
import {compareValues, sortRows} from './table_sort.js';

const rows = JSON.parse(process.argv[2]);
const missing = (row, key) => (row[key] === null || row[key] === undefined ? -Infinity : row[key]);
const logins = (sorted) => sorted.map((row) => row.login);
process.stdout.write(JSON.stringify({
  compare: [compareValues(2, 10), compareValues('2', '10'), compareValues('etu10', 'etu9'), compareValues('10.0.1.9', '10.0.1.10'),
            compareValues('Étude', 'etude'), compareValues(null, ''), compareValues(undefined, 'a'), compareValues(-Infinity, 0),
            compareValues(Infinity, 5), compareValues(3, '3'), compareValues(NaN, -Infinity)].map(Math.sign),
  byLoginAsc: logins(sortRows(rows, {key: 'login', asc: true})),
  byLoginDesc: logins(sortRows(rows, {key: 'login', asc: false})),
  byTimeDesc: logins(sortRows(rows, {key: 'time', asc: false}, {value: missing})),
  byTimeAsc: logins(sortRows(rows, {key: 'time', asc: true}, {value: missing})),
  byNameTies: logins(sortRows(rows, {key: 'name', asc: true})),
  byNameTieKey: logins(sortRows(rows, {key: 'name', asc: true}, {tieKey: 'login'})),
  untouched: logins(rows),
}));
"""
TABLE_SORT_ROWS = [{'login': 'etu10', 'name': 'b', 'time': 5}, {'login': 'etu9', 'name': 'A', 'time': None},
                   {'login': 'Etu2', 'name': 'b', 'time': 50}, {'login': 'prof', 'name': '', 'time': 5}]

# activity.js on a fake page: the listeners recorded, a clock and timers moved by hand, a socket
# that takes the frames or not; a frame is noted [ago, the time it left]
ACTIVITY_RUNNER = """\
import {createActivityTracker, ACTIVITY_EVENTS, ACTIVITY_INTERVAL} from './activity.js';

function page({open = true} = {}) {
  let clock = 0;
  let nextId = 1;
  const listeners = {};
  const options = {};
  const timers = [];
  const sent = [];
  const socket = {open};
  const tracker = createActivityTracker({
    target: {
      addEventListener(type, fn, opts) { listeners[type] = fn; options[type] = opts; },
      removeEventListener(type) { delete listeners[type]; },
    },
    send: (frame) => {
      if (!socket.open) {
        return false;
      }
      sent.push([frame.t === 'activity' ? frame.ago : frame, clock]);
      return true;
    },
    now: () => clock,
    setTimer: (fn, ms) => { timers.push({id: nextId, fn, at: clock + ms}); return nextId++; },
    clearTimer: (id) => { timers.splice(timers.findIndex((t) => t.id === id), 1); },
  });
  return {
    tracker, sent, socket, listeners, options, timers,
    gesture(type = 'keydown') {
      if (listeners[type]) {
        listeners[type]({type});
      }
    },
    advance(ms) {             // the clock moved, the timers due run on their time
      const end = clock + ms;
      for (;;) {
        timers.sort((a, b) => a.at - b.at);
        if (!timers.length || timers[0].at > end) {
          break;
        }
        const timer = timers.shift();
        clock = timer.at;
        timer.fn();
      }
      clock = end;
    },
  };
}

const a = page();
const out = {interval: ACTIVITY_INTERVAL, events: Object.keys(a.listeners).sort(), declared: [...ACTIVITY_EVENTS].sort(),
             capture: Object.values(a.options).every((o) => o && o.capture === true)};
a.gesture('pointerdown');                 // the first gesture: at once
for (const step of [1000, 1000, 7000]) {  // then a burst: one frame at the end of the interval
  a.advance(step);
  a.gesture();
}
out.pending = a.timers.length;
a.advance(1000);
a.advance(60000);                         // nothing more while the user does nothing
a.gesture('wheel');                       // after a quiet minute: at once again
a.advance(3000);
a.gesture();
a.advance(7000);
out.timeline = a.sent;

const b = page({open: false});            // the socket down: the gesture kept
b.gesture();
b.advance(30000);
b.tracker.resend();
out.down = b.sent.length;
b.socket.open = true;
b.tracker.resend();
b.tracker.resend();                       // nothing kept any more
b.advance(1000);
b.gesture();                              // inside the interval, and the socket drops before its end
b.socket.open = false;
b.advance(9000);
out.refused = [b.sent.length, b.timers.length];
b.advance(5000);
b.gesture();                              // tried again at the next gesture
b.socket.open = true;
b.tracker.resend();
out.closed = b.sent;

const c = page();
c.gesture();
c.advance(1000);
c.gesture();
const before = c.timers.length;
c.tracker.stop();
c.gesture();
c.advance(20000);
c.tracker.resend();
out.stopped = {before, timers: c.timers.length, listeners: Object.keys(c.listeners).length, frames: c.sent.length};
process.stdout.write(JSON.stringify(out));
"""


POINTER_MODEL_RUNNER = """\
import {nodePath, resolvePath, parseLocator, parseSelection, selectionCells, selectionRows, terminalSelectionLength,
        cellAt, cellFractions, fraction, rowText, withoutRows, MAX_PATH_DEPTH, MAX_ROW_TEXT} from './pointer_model.js';

// a fake DOM: nodes with childNodes and parentNode only
function node(...children) {
  const n = {childNodes: children, parentNode: null};
  for (const c of children) { c.parentNode = n; }
  return n;
}
const text = node();
const code = node(node());
const p = node(node(), text, code);
const h1 = node(node());
const root = node(h1, p);
const outside = node(node());
const chainRoot = node();
let deepest = chainRoot;
for (let i = 0; i < MAX_PATH_DEPTH + 2; i++) { const child = node(); child.parentNode = deepest; deepest.childNodes = [child]; deepest = child; }

const path = nodePath(root, text);
const resolved = resolvePath(root, path);
const short = resolvePath(root, [1, 7, 2]);
const empty = resolvePath(root, []);

// two terminals showing the same output: the presenter's wrote a blank line of its own first
// and has 24 rows, the spectator's (its grid is the pty's) starts on the first row
const presenter = ['', 'mock$ echo sel$((1))ect', 'sel1ect', 'mock$'];
const spectator = ['mock$ echo sel$((1))ect', 'sel1ect', 'mock$'];
const at = (lines) => (y) => (y < lines.length ? lines[y] : '');
const selected = selectionCells({start: {x: 0, y: 2}, end: {x: 7, y: 2}}, 3, at(presenter));
const repeated = ['mock$', 'x', 'mock$', 'x', 'mock$'];
const promptMiddle = selectionCells({start: {x: 0, y: 2}, end: {x: 5, y: 2}}, 4, at(repeated));
const span = selectionCells({start: {x: 3, y: 1}, end: {x: 2, y: 3}}, 4, at(['a', 'bb', 'ccc', 'dddd', 'e']));
process.stdout.write(JSON.stringify({
  path,
  roundTrip: resolved.node === text && resolved.exact,
  rootPath: nodePath(root, root),
  codeText: nodePath(root, code.childNodes[0]),
  outside: nodePath(root, outside.childNodes[0]),
  tooDeep: nodePath(chainRoot, deepest),
  short: {exact: short.exact, isP: short.node === p},
  empty: {exact: empty.exact, isRoot: empty.node === root},
  lengths: [terminalSelectionLength(3, 10, 5, 12, 80), terminalSelectionLength(3, 10, 9, 10, 80), terminalSelectionLength(0, 10, 80, 10, 80)],
  selected,
  onSpectator: selectionRows(selected, 2, 25, at(spectator)),
  lagging: selectionRows(selected, 0, 25, at(spectator.slice(0, 2))),
  notYet: selectionRows(selected, 0, 25, at(spectator.slice(0, 1))),
  ahead: selectionRows(selected, 5, 25, at([...spectator, 'more', 'mock$', 'end'])),
  farAway: selectionRows(selected, 300, 400, at(spectator)),
  promptMiddle: selectionRows(promptMiddle, 4, 5, at(repeated)),
  span,
  spanFound: selectionRows(span, 6, 8, at(['', '', 'a', 'bb', 'ccc', 'dddd', 'e', ''])),
  longText: rowText('x'.repeat(MAX_ROW_TEXT + 10)).length,
  cells: [cellAt(0.5, 0.25, 80, 24), cellAt(0.51, 0.26, 80, 24), cellAt(1, 1, 80, 24), cellAt(-0.2, 0.5, 80, 24)],
  fractions: [
    cellFractions({col: 40, fromCursor: 2, fx: 0.5, fy: 0.5}, 10, 0, 80, 24),
    cellFractions({col: 40, fromCursor: 2, fx: 0.5, fy: 0.5}, 110, 100, 80, 24),
    cellFractions({col: 100, fromCursor: 0, fx: 0.5, fy: 0}, 10, 0, 80, 24),
    cellFractions({col: 0, fromCursor: 12, fx: 0, fy: 0}, 10, 0, 80, 24),
    cellFractions({col: 0, fromCursor: -20, fx: 0, fy: 0}, 10, 0, 80, 24),
  ],
  locators: [
    parseLocator({tab: 'informations', path: [0, 1], fx: 0.5, fy: 0.25}),
    parseLocator({tab: 'informations', path: [0, 1, 0], offset: 12, len: 40, fy: 0.5}),
    parseLocator({tabbar: true, path: [2], fx: 0.1, fy: 0.9}),
    parseLocator({terminal: 'abc', col: 3, fromCursor: -2, fx: 0.3, fy: 0.8}),
    parseLocator({terminal: 'abc', part: 'window', fx: 0.3, fy: 0.8}),
  ],
  badLocators: [null, 'x', {tab: 1, path: [], fx: 0, fy: 0}, {tab: 'a', path: ['x'], fx: 0, fy: 0},
                {terminal: 'id', col: 1, fromCursor: 0, fx: 2, fy: 0}, {terminal: 'id', part: 'frame', fx: 0, fy: 0},
                {terminal: 'id', fx: 0.5, fy: 0.5}, {terminal: 'id', col: 1.5, fromCursor: 0, fx: 0, fy: 0},
                {tab: 'a', path: [0], offset: 3, fy: 0}, {tab: 'a', path: [0], fy: 0}].map(parseLocator),
  selections: [
    parseSelection({tab: 'informations', start: {path: [1, 1], offset: 2, len: 40}, end: {path: [1, 2, 0], offset: 3}}),
    parseSelection({terminal: 'abc', ...selected}),
  ],
  badSelections: [null, {tab: 'a'}, {tab: 'a', start: {path: [0], offset: 1}, end: {path: [0], offset: -1}},
                  {terminal: 'abc', start: {x: 2, fromCursor: 5, text: ''}, end: {x: 'a', fromCursor: 3, text: ''}},
                  {terminal: 'abc', start: {x: 2, fromCursor: 5}, end: {x: 4, fromCursor: 3, text: ''}},
                  {terminal: 'abc', start: {x: 2, fromCursor: 1, text: ''}, end: {x: 4, fromCursor: 3, text: ''}},
                  {terminal: 'abc', start: {x: 2, fromCursor: 1, text: 'y'.repeat(MAX_ROW_TEXT + 1)}, end: {x: 4, fromCursor: 0, text: ''}},
                 ].map(parseSelection),
  fractionsOf: [fraction(150, 100, 200), fraction(50, 100, 200), fraction(400, 100, 200), fraction(5, 0, 0), fraction(10, 0, 30)],
  // a table whose rows are at [0, 1, row] and whose second row the other page lacks
  withoutRows: [
    withoutRows([0, 1, 3, 0], [0, 1], [1]), withoutRows([0, 1, 0, 2], [0, 1], [1]), withoutRows([0, 1, 1, 0], [0, 1], [1]),
    withoutRows([0, 1], [0, 1], [1]), withoutRows([0, 0, 2], [0, 1], [1]), withoutRows([0], [0, 1], [1]),
    withoutRows([0, 1, 5], [0, 1], [1, 2, 7]), withoutRows([0, 0, 0, 2, 1], [0, 0, 0], [0]),
  ],
  nothingMissing: (() => { const p = [0, 1, 3]; return withoutRows(p, [0, 1], []) === p && withoutRows(p, [0, 1], [5]) === p; })(),
}));
"""


class TestPointerModel:
    """The pure helpers of pointer_model.js (the presenter's pointer and selection of a
    presentation: the paths of child indices naming a node of a pane, the cells of a terminal
    counted from its cursor and found again by the text of their rows, the shapes of the locators
    and selections), run by the ``js`` runtime on a fake DOM, skipped without one."""

    def test_model(self, tmp_path, js):
        runner = js_project(tmp_path, POINTER_MODEL_RUNNER, 'pointer_model.js')
        out = json.loads(js.run(tmp_path, runner))
        assert out['path'] == [1, 1] and out['roundTrip'] is True and out['rootPath'] == []
        assert out['codeText'] == [1, 2, 0] and out['outside'] is None and out['tooDeep'] is None
        assert out['short'] == {'exact': False, 'isP': True} and out['empty'] == {'exact': True, 'isRoot': True}
        assert out['lengths'] == [162, 6, 80]
        # the rows counted from the cursor, with their text: the same line on the spectator's
        # terminal whatever its height and the blank line the presenter's wrote first; found when
        # the spectator's output lags or runs ahead, not before it holds the row nor far away
        assert out['selected'] == {'start': {'x': 0, 'fromCursor': 1, 'text': 'sel1ect'},
                                   'end': {'x': 7, 'fromCursor': 1, 'text': 'sel1ect'}}
        found = {'startX': 0, 'startY': 1, 'endX': 7, 'endY': 1}
        assert out['onSpectator'] == found and out['lagging'] == found and out['ahead'] == found
        assert out['notYet'] is None and out['farAway'] is None
        assert out['promptMiddle'] == {'startX': 0, 'startY': 2, 'endX': 5, 'endY': 2}    # the nearest of the same lines
        assert out['span'] == {'start': {'x': 3, 'fromCursor': 3, 'text': 'bb'}, 'end': {'x': 2, 'fromCursor': 1, 'text': 'dddd'}}
        assert out['spanFound'] == {'startX': 3, 'startY': 3, 'endX': 2, 'endY': 5}
        assert out['longText'] == 256
        assert out['cells'] == [{'col': 40, 'row': 6, 'fx': 0, 'fy': 0}, {'col': 40, 'row': 6, 'fx': 0.8, 'fy': 0.24},
                                {'col': 79, 'row': 23, 'fx': 1, 'fy': 1}, {'col': 0, 'row': 12, 'fx': 0, 'fy': 0}]
        assert out['fractions'] == [{'fx': 0.5062, 'fy': 0.3542}, {'fx': 0.5062, 'fy': 0.3542}, {'fx': 1, 'fy': 0.4167},
                                    None, None]
        assert out['locators'] == [
            {'tab': 'informations', 'path': [0, 1], 'fx': 0.5, 'fy': 0.25},
            {'tab': 'informations', 'path': [0, 1, 0], 'offset': 12, 'len': 40, 'fy': 0.5},
            {'tabbar': True, 'path': [2], 'fx': 0.1, 'fy': 0.9},
            {'terminal': 'abc', 'part': 'screen', 'col': 3, 'fromCursor': -2, 'fx': 0.3, 'fy': 0.8},
            {'terminal': 'abc', 'part': 'window', 'fx': 0.3, 'fy': 0.8},
        ]
        assert out['badLocators'] == [None] * 10
        assert out['selections'] == [
            {'tab': 'informations', 'start': {'path': [1, 1], 'offset': 2, 'len': 40}, 'end': {'path': [1, 2, 0], 'offset': 3}},
            {'terminal': 'abc', **out['selected']},
        ]
        assert out['badSelections'] == [None] * 7
        assert out['fractionsOf'] == [0.25, 0, 1, 0, 0.3333]
        # a place of the presenter's table on a page lacking some of its rows (the hidden machines
        # of a debug project, for the students watching): a later row moves up, a place in a
        # missing row or on the container itself is dropped, anything else is left as it is
        assert out['withoutRows'] == [[0, 1, 2, 0], [0, 1, 0, 2], None, None, [0, 0, 2], [0], [0, 1, 3], [0, 0, 0, 1, 1]]
        assert out['nothingMissing'] is True      # the very path: a presentation without hidden row publishes as before
        assert not re.search(r'\b(document|window)\.', (JS / 'pointer_model.js').read_text(encoding='utf-8'))


class TestTableSort:
    """table_sort.js (the headers sorting the tables of the History page) run by the ``js``
    runtime, skipped without one: numbers numerically, texts with the collation of the site
    (accents and case ignored, digit runs as numbers), the ties by a key or in the arrival order."""

    def test_compare_and_sort(self, tmp_path, js):
        runner = js_project(tmp_path, TABLE_SORT_RUNNER, 'table_sort.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps(TABLE_SORT_ROWS)))
        assert out['compare'] == [-1, -1, 1, -1, 0, 0, -1, -1, 1, 0, 0]
        assert out['byLoginAsc'] == ['Etu2', 'etu9', 'etu10', 'prof']
        assert out['byLoginDesc'] == ['prof', 'etu10', 'etu9', 'Etu2']
        assert out['byTimeDesc'] == ['Etu2', 'etu10', 'prof', 'etu9']       # the ties in the arrival order
        assert out['byTimeAsc'] == ['etu9', 'etu10', 'prof', 'Etu2']
        assert out['byNameTies'] == ['prof', 'etu9', 'etu10', 'Etu2']
        assert out['byNameTieKey'] == ['prof', 'etu9', 'Etu2', 'etu10']
        assert out['untouched'] == ['etu10', 'etu9', 'Etu2', 'prof']        # a sorted copy


class TestActivityTracker:
    """activity.js (the gestures of the owner on a project page reported on its events socket:
    the Last action column of the Watch page) run by the ``js`` runtime on a fake page, skipped
    without one."""

    def test_frames(self, tmp_path, js):
        runner = js_project(tmp_path, ACTIVITY_RUNNER, 'activity.js')
        out = json.loads(js.run(tmp_path, runner))
        # keys, clicks and touches, the wheel: never a mouse that only moves, nor `scroll` (the
        # output of a terminal scrolls by itself); capturing, xterm and noVNC stop the propagation
        assert out['events'] == out['declared'] == ['keydown', 'pointerdown', 'wheel'] and out['capture'] is True
        assert out['interval'] == 10000 and out['pending'] == 1
        # [seconds since the gesture, time of the frame]: the first gesture at once, a burst as
        # one frame at the end of the interval with the age of its last gesture, silence while
        # the user does nothing
        assert out['timeline'] == [[0, 0], [1, 10000], [0, 70000], [7, 80000]]
        # a socket that is down: the gesture kept with its age until resend(), once
        assert out['down'] == 0 and out['refused'] == [1, 0]
        assert out['closed'] == [[30, 30000], [0, 45000]]
        assert out['stopped'] == {'before': 1, 'timers': 0, 'listeners': 0, 'frames': 1}

    def test_wiring(self):
        """The pages of the students of the project report — its owner, the participants of a
        shared project — (never a spectator's, in the owner's name when the owner presents, nor
        a helping instructor's), on the events socket, and again when the socket opens; the
        Watch page shows the age the agent computed."""
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert "import {createActivityTracker} from './activity.js';" in project
        assert 'const student = isOwner || participant;' in project
        assert 'const participant = !isOwner && !isInstructor && !spectator;' in project
        assert 'student && !spectator ? createActivityTracker({send: (frame) => events.send(frame)}) : null' in project
        assert 'activity.resend()' in project and 'activity.stop()' in project
        events = (JS / 'events.js').read_text(encoding='utf-8')
        assert 'super(path, {onMessage: onEvent, onReconnect, onOpen, onClose});' in events
        watch = (JS / 'watch.js').read_text(encoding='utf-8')
        assert "case 'last_action': return actionAge(row) === null ? -Infinity : -actionAge(row);" in watch
        assert "actionAge(row) === null ? '' : ageText(actionAge(row))" in watch


# base_path.js without a page (the modules run by these tests), then on fake pages under a
# sub-path, at the root and without the attribute
BASE_PATH_RUNNER = """\
import {basePath, siteUrl, appPath} from './base_path.js';

const out = {};
out.noPage = [basePath(), siteUrl('/projects'), appPath('/projects/a01/x')];
const page = (dataset, pathname) => {
  globalThis.document = {body: {dataset}};
  globalThis.window = {location: {pathname}};
};
page({basePath: '/sre'}, '/sre/projects/a01/x');
out.sub = [basePath(), siteUrl('/api/me'), siteUrl('/projects?x=1'), appPath(), appPath('/sre'), appPath('/sre/'),
           appPath('/sre/open'), appPath('/sreX/open'), appPath('/open')];
page({basePath: ''}, '/projects');
out.root = [basePath(), siteUrl('/api/me'), appPath(), appPath('/')];
page({}, '/watch');
out.noAttribute = [basePath(), siteUrl('/api/me'), appPath()];
process.stdout.write(JSON.stringify(out));
"""


class TestBasePath:
    """base_path.js (the sub-path of the site, ``base_path`` of web.toml) run by the ``js``
    runtime, skipped without one, and the rule it stands for: the modules name application
    paths, the sub-path is added where a URL is handed to the browser."""

    def test_paths(self, tmp_path, js):
        runner = js_project(tmp_path, BASE_PATH_RUNNER)
        out = json.loads(js.run(tmp_path, runner))
        assert out['noPage'] == ['', '/projects', '/projects/a01/x']
        # only the sub-path itself is taken away: /sreX is another path
        assert out['sub'] == ['/sre', '/sre/api/me', '/sre/projects?x=1', '/projects/a01/x', '/', '/', '/open',
                              '/sreX/open', '/open']
        assert out['root'] == ['', '/api/me', '/projects', '/']
        assert out['noAttribute'] == ['', '/api/me', '/watch']

    def test_a_leaf_module(self):
        """Imported by i18n.js and api.js, hence by every page and by the modules these tests run
        without a browser: no import, nothing read at the top level."""
        text = (JS / BASE_PATH_MODULE).read_text(encoding='utf-8')
        assert not re.search(r'^\s*import\b', text, re.M)
        assert "typeof document === 'undefined'" in text

    def test_requests_and_sockets_go_through_api_js(self):
        """api.js adds the sub-path to every request and WebSocket URL: no module calls fetch()
        itself (i18n.js does, with siteUrl()), and a module opening a WebSocket builds its URL
        with wsUrl().  moodle_client.js alone calls another site, a Moodle server of web.toml
        (tests/test_web_moodle.py: every address it asks starts with the URL of that server)."""
        api = (JS / 'api.js').read_text(encoding='utf-8')
        assert 'response = await fetch(siteUrl(url), options);' in api
        assert 'return scheme + window.location.host + siteUrl(path);' in api
        assert "window.location.href = siteUrl('/login');" in api
        assert 'await fetch(siteUrl(`/i18n/' in (JS / 'i18n.js').read_text(encoding='utf-8')
        sockets = 0
        for module in js_modules():
            name = module.relative_to(JS).as_posix()
            text = module.read_text(encoding='utf-8')
            if name not in ('api.js', 'i18n.js', 'moodle_client.js'):
                assert not re.search(r'\bfetch\(', text), name
            if 'new WebSocket(' in text:
                assert 'wsUrl(' in text and not re.search(r"new WebSocket\(\s*[`'\"]", text), name
                sockets += 1
        assert sockets == 3

    def test_no_root_absolute_url_handed_to_the_browser(self):
        """A navigation, a link, an image, a frame or a dynamic import never takes a literal
        path from the root: siteUrl() (or projectUrl(), which calls it) gives the URL.  The
        location of the page is read through appPath() alone, so that the page a browser reports
        and the pages exam.js compares are application paths."""
        sink = re.compile(r"""(?:location\.(?:assign|replace)\(|window\.open\(|location\.href\s*=|\.(?:href|src)\s*=|"""
                          r"""\b(?:href|src):|\bimport\()\s*[`'"]/""")
        for module in js_modules():
            name = module.relative_to(JS).as_posix()
            text = module.read_text(encoding='utf-8')
            found = sink.search(text)
            assert not found, f"{name}: {found.group(0) if found else ''}"
            if name != BASE_PATH_MODULE:
                assert 'location.pathname' not in text, name
        assert "return siteUrl(`/projects/${encodeURIComponent(host)}/${encodeURIComponent(runningLabName)}`);" in (
            JS / 'creation.js').read_text(encoding='utf-8')
        base = (JS / 'base.js').read_text(encoding='utf-8')
        assert "{page: appPath(), client: clientId()}" in base
        assert 'window.location.assign(siteUrl(message.url));' in base and "el('iframe', {src: siteUrl(url)})" in base
        exam = (JS / 'exam.js').read_text(encoding='utf-8')
        assert 'const path = appPath();' in exam and "window.location.assign('/projects')" not in exam
        webconf = (JS / 'webconf.js').read_text(encoding='utf-8')
        assert 'window.open(siteUrl(state.joinUrl),' in webconf and 'src: siteUrl(url),' in webconf
        assert 'window.location.assign(siteUrl(body.dataset.joinUrl));' in (JS / 'webconf_left.js').read_text(encoding='utf-8')
        # the noVNC module is found from the module that loads it, the logout form by the end of its action
        assert "const NOVNC_MODULE = '../../vendor/novnc/core/rfb.js';" in (JS / 'tabs' / 'display.js').read_text(encoding='utf-8')
        assert (JS / 'tabs' / '../../vendor/novnc/core/rfb.js').resolve() == (STATIC / 'vendor/novnc/core/rfb.js').resolve()
        assert """document.querySelector('form[action$="/logout"]')""" in (JS / 'logout.js').read_text(encoding='utf-8')


class TestJavaScript:
    def test_the_types_of_the_networks_tab(self):
        """The Networks tab names the type of a network from its mode in info.json (the words of
        the Qt view): a cable is a Cable, a cable-hub (which only a debug project lists as such:
        the agent tells it as a cable to who does not see the hidden machines) a Cable-hub; an
        unknown mode a Hub.  Each label is in both catalogs."""
        source = (JS / 'tabs' / 'networks.js').read_text(encoding='utf-8')
        modes = dict(re.findall(r"^const (MODE_\w+) = '([^']+)';$", source, re.M))
        assert modes == {'MODE_MANAGED': 'managed', 'MODE_SWITCH': 'switch', 'MODE_CABLE': 'cable',
                         'MODE_CABLE_HUB': 'cable-hub'}
        label = source[source.index('function modeLabel(mode) {'):source.index('// \'up\' alone')]
        assert re.findall(r"if \(mode === (\w+)\) \{\s*return _\('([^']+)'\);\s*\}", label) == [
            ('MODE_MANAGED', 'Manageable switch'), ('MODE_SWITCH', 'Switch'), ('MODE_CABLE', 'Cable'),
            ('MODE_CABLE_HUB', 'Cable-hub')]
        assert label.rstrip().endswith("return _('Hub');\n}")
        for lang, cable, cable_hub in (('fr', 'Câble', 'Câble-hub'), ('de', 'Kabel', 'Kabel-Hub')):
            catalog = (ROOT / 'locale' / lang / 'LC_MESSAGES' / 'sreweb.po').read_text(encoding='utf-8')
            assert f'msgid "Cable"\nmsgstr "{cable}"\n' in catalog, lang
            assert f'msgid "Cable-hub"\nmsgstr "{cable_hub}"\n' in catalog, lang
        # the rows the students have not (a network only hidden machines use) are those the agent
        # marks hidden: left out of a place the presenter publishes
        assert "hiddenRows = (project.switches || []).flatMap((network, row) => (network.hidden ? [row] : []));" in source

    def test_the_words_of_the_link_states(self):
        """The column of the links has a word for each state `sre links` gives, the same in the Qt
        view, and a colour; *up* has an entry of its own (a host of the pool that is *up* is
        another word in French and in German)."""
        source = (JS / 'tabs' / 'networks.js').read_text(encoding='utf-8')
        words = dict(re.findall(r"case '([\w-]+)': return _\('([^']+)'\);", source)) | {'up': 'up (link)'}
        assert "case 'up': return upLabel();" in source
        assert set(words) == set(params.link_states)
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        for state in params.link_states:
            assert f'.link-state.{state}' in css, state
        assert "el('th', {}, _('Link state'))" in source
        for lang in ('fr', 'de'):
            catalog = (ROOT / 'locale' / lang / 'LC_MESSAGES' / 'sreweb.po').read_text(encoding='utf-8')
            qt = (ROOT / 'translations' / f'sysreseval_{lang}.ts').read_text(encoding='utf-8')
            qt = qt[qt.index('<name>SwitchesView</name>'):]
            for word in [*words.values(), 'Link state']:
                translated = re.search(rf'^msgid "{re.escape(word)}"\nmsgstr "(.+)"$', catalog, re.M).group(1)
                assert f'<source>{word.removesuffix(" (link)")}</source>\n        <translation>{translated}</translation>' in qt, (lang, word)

    def test_table_sort_shared_by_the_history_views(self):
        """The two list tables of the History page and the users / labs tables of its statistics
        sort their rows through table_sort.js (one notion of a sortable header), a pure module
        (runs under node); the default orders are the server's."""
        for name in ('history.js', 'history_stats.js'):
            text = (JS / name).read_text(encoding='utf-8')
            assert "from './table_sort.js'" in text, name
            assert 'function sortRows' not in text and 'function markSort' not in text and 'function setupSort' not in text, name
        history = (JS / 'history.js').read_text(encoding='utf-8')
        assert "events: {key: 'ts', asc: false}" in history and "sessions: {key: 'end', asc: false}" in history
        assert 'isOpen(session) ? Infinity' in history
        assert not re.search(r'\bdocument\.', (JS / 'table_sort.js').read_text(encoding='utf-8'))   # pure: runs under node

    def test_exam_state_shared_by_the_pages(self):
        """One notion of the exam a student is in: exam.js fetches GET /api/exam (on the pushes
        of the presence socket base.js hands it, and as a fallback poll), paints the body and
        dispatches `sre-exam`; the Projects and project pages read that state, never /api/exam
        themselves; the top bars take --exam-bg through the body class; the Logout dialog
        leaves the exam projects alone."""
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert '--exam-bg:' in css and re.search(r'body\.exam-bound \.topbar[^{]*\{[^}]*var\(--exam-bg\)', css)
        assert '#exam-ended' in css and 'z-index: 1100' in css.split('#exam-ended')[1].split('}')[0]
        exam = (JS / 'exam.js').read_text(encoding='utf-8')
        assert "api.get('/api/exam')" in exam and "'sre-exam-push'" in exam and "new CustomEvent('sre-exam'" in exam
        assert "'exam-bound'" in exam and '/dismiss' in exam and 'i18n.init()' in exam
        base = (JS / 'base.js').read_text(encoding='utf-8')
        assert "message.t === 'exam'" in base and "'sre-exam-push'" in base and 'setupExam()' in base
        for name in ('projects.js', 'project.js'):
            text = (JS / name).read_text(encoding='utf-8')
            assert "from './exam.js'" in text and "'sre-exam'" in text and "'/api/exam'" not in text, name
        projects = (JS / 'projects.js').read_text(encoding='utf-8')
        assert 'prestart_at' in projects and 'http_status === 409' in projects
        # the automatic start of an exam lab names the lab and nothing else: an exam project
        # never starts with a form of the lab (the Open page keeps it, below), so the page that
        # starts them holds nothing of a flavor
        assert "{json: {lab: lab.lab}}" in projects and 'flavor' not in projects.lower()
        assert 'closeButton.hidden = true' in (JS / 'project.js').read_text(encoding='utf-8')
        logout = (JS / 'logout.js').read_text(encoding='utf-8')
        assert 'project.exam' in logout
        # the Open page and the members dialog share the dialogs of creation.js / login_picker.js
        assert "from './login_picker.js'" in (JS / 'group_members.js').read_text(encoding='utf-8')
        assert "from './login_picker.js'" in (JS / 'exams_form.js').read_text(encoding='utf-8')
        assert 'flavorDialog(' in (JS / 'open.js').read_text(encoding='utf-8')
        assert "from './form.js'" not in (JS / 'open.js').read_text(encoding='utf-8')

    def test_a_socket_closed_by_the_exam(self):
        """The portal closes a socket of a project that the exam of the user no longer allows
        with a code of its own: the terminals and the display say why, and the project page
        asks which exam the user is in (it then leaves, as for a push of the exam)."""
        from sreweb.portal.examsockets import WS_EXAM_REFUSED
        exam = (JS / 'exam.js').read_text(encoding='utf-8')
        assert exam.count(f'export const WS_EXAM_REFUSED = {WS_EXAM_REFUSED};') == 1 and WS_EXAM_REFUSED == 4414
        said = f"case {WS_EXAM_REFUSED}: return _('Connection closed by the rules of your exam.');"
        for name in ('terminal.js', 'tabs/display.js'):
            module = (JS / name).read_text(encoding='utf-8')
            assert module.count(said) == 1, name
            # among the codes that have a sentence: the reason of the frame is for the others
            assert module.index('function closeMessage(code)') < module.index(said) < module.index('default:'), name
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert "import {currentExam, isBound, labOfRunningLabName, refreshExam, WS_EXAM_REFUSED} from './exam.js';" \
            in project
        on_close = project[project.index('  onClose: (ev) => {'):]
        on_close = on_close[:on_close.index('\n});')]
        asks = on_close.index('if (ev.code === WS_EXAM_REFUSED && !state.closed) {')
        # asked for the owner's page too: before the lines that are a participant's
        assert asks < on_close.index('refreshExam();') < on_close.index('if (!participant || state.closed) {')
        # a terminal closed that way keeps its session: Reconnect joins the same shell once the
        # exam allows it (only a refused socket forgets it)
        terminal = (JS / 'terminal.js').read_text(encoding='utf-8')
        assert str(WS_EXAM_REFUSED) not in terminal.replace(said, '')

    def test_a_socket_closed_with_the_presentation(self):
        """The portal closes what a spectator was relayed of the project (events, terminal,
        display) with the code of the presentation sockets when the presentation is no longer
        shown to them: a terminal and the display say why, in each language, and the page of
        the spectator shows that it is over instead of opening its events socket again (the
        portal would refuse it for ever)."""
        from sreweb.portal.presentation import PRESENTATION_ENDED_TEXT, WS_PRESENTATION_ENDED
        assert WS_PRESENTATION_ENDED == 4411 and PRESENTATION_ENDED_TEXT == 'the presentation has ended'
        sentence = 'The presentation has ended.'
        said = f"case {WS_PRESENTATION_ENDED}: return _('{sentence}');"
        for name in ('terminal.js', 'tabs/display.js'):
            module = (JS / name).read_text(encoding='utf-8')
            assert module.count(said) == 1, name
            assert module.index('function closeMessage(code)') < module.index(said) < module.index('default:'), name
            assert str(WS_PRESENTATION_ENDED) not in module.replace(said, ''), name
        for lang in PO_LANGS:
            catalog = po_of(lang).read_text(encoding='utf-8')
            entry = catalog[catalog.index(f'msgid "{sentence}"\n'):].split('\n\n', 1)[0].splitlines()
            assert len(entry) == 2 and entry[1].startswith('msgstr "') and len(entry[1]) > 30, lang
            assert sentence not in entry[1], lang
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert project.count(f'const WS_PRESENTATION_ENDED = {WS_PRESENTATION_ENDED};') == 1
        assert str(WS_PRESENTATION_ENDED) not in project.replace(f'const WS_PRESENTATION_ENDED = {WS_PRESENTATION_ENDED};', '')
        on_close = project[project.index('  onClose: (ev) => {'):]
        on_close = on_close[:on_close.index('\n});')]
        ended = on_close.index('if (ev.code === WS_PRESENTATION_ENDED && spectator) {')
        # for a spectator alone (a participant who is one is on the page of the presentation),
        # before the lines of a participant, and the socket is not opened again
        assert ended < on_close.index('presentationEnded();') < on_close.index('return false;') \
            < on_close.index('if (!participant || state.closed) {')
        # the socket of the presentation itself, as before, by the same name
        assert 'if (ev.code === WS_PRESENTATION_ENDED || ev.code === 4403 || ev.code === 4404) {' in project
        assert (JS / 'present.js').read_text(encoding='utf-8').count(
            f'const WS_PRESENTATION_ENDED = {WS_PRESENTATION_ENDED};') == 1

    def test_a_socket_that_was_one_too_many(self):
        """At the limit of the sockets of a user the portal accepts a terminal and the display
        and closes them at once with a code of its own: both say why, in each language.  The
        sockets a page opens again by itself are refused before they open: their module waits
        longer after each failure, and starts again from the first delay only once one opened."""
        from sreweb.portal.socketlimits import TOO_MANY_TEXT, WS_TOO_MANY
        assert WS_TOO_MANY == 4429
        sentence = 'Too many connections are open with your account: close a page or a terminal.'
        said = f"case {WS_TOO_MANY}: return _('{sentence}');"
        for name in ('terminal.js', 'tabs/display.js'):
            module = (JS / name).read_text(encoding='utf-8')
            assert module.count(said) == 1, name
            assert module.index('function closeMessage(code)') < module.index(said) < module.index('default:'), name
            assert str(WS_TOO_MANY) not in module.replace(said, ''), name
        # a terminal refused that way keeps its session: Reconnect joins the same shell
        terminal = (JS / 'terminal.js').read_text(encoding='utf-8')
        assert '} else if (this.sessionId && ev.code !== 4403) {' in terminal
        for lang in PO_LANGS:
            catalog = po_of(lang).read_text(encoding='utf-8')
            entry = catalog[catalog.index(f'msgid "{sentence}"\n'):].split('\n\n', 1)[0].splitlines()
            assert len(entry) == 2 and entry[1].startswith('msgstr "') and len(entry[1]) > 40, lang
            assert sentence not in entry[1], lang
        # what the page of before shows in a terminal is the reason of the frame: no path, no name
        assert TOO_MANY_TEXT == 'too many connections are open'
        events = (JS / 'events.js').read_text(encoding='utf-8')
        opened = events[events.index("socket.addEventListener('open', () => {"):]
        opened = opened[:opened.index("socket.addEventListener('message'")]
        closed = events[events.index("socket.addEventListener('close', (ev) => {"):events.index('  send(obj) {')]
        assert 'this.delay = FIRST_DELAY;' in opened and 'FIRST_DELAY' not in closed
        assert 'this.delay = Math.min(this.delay * 2, MAX_DELAY);' in closed
        for name, path in (('base.js', 'presence'), ('present.js', 'presentationUrl('), ('focus.js', 'focusUrl('),
                           ('project.js', '/api/presentations/')):
            module = (JS / name).read_text(encoding='utf-8')
            assert 'new ReconnectingSocket(' in module and path in module, name

    def test_group_matching_shared_by_the_pages(self):
        """The pages match a row against a group through groups_model.js (one notion of a group
        key), never by comparing the department string themselves; the audience dialog of the
        presentations and of the web conferences is one module."""
        for name in ('watch.js', 'watch_summary.js', 'audience_dialog.js', 'groups.js', 'group_members.js'):
            assert "from './groups_model.js'" in (JS / name).read_text(encoding='utf-8'), name
        watch = (JS / 'watch.js').read_text(encoding='utf-8')
        assert 'rowMatchesGroup(row, state.group)' in watch and "el('optgroup'" in watch
        assert "table.dataset.groupSources === 'true'" in watch and 'row.group === state.group' not in watch
        # the group chosen last is remembered by the browser (tests/test_web_watch_browser.py drives it)
        assert "'sreweb.watch'" in watch and 'window.localStorage' in watch and 'storedGroup()' in watch
        summary = (JS / 'watch_summary.js').read_text(encoding='utf-8')
        assert 'rowMatchesGroup(r, c.group)' in summary and 'r.group === c.group' not in summary
        audience = (JS / 'audience_dialog.js').read_text(encoding='utf-8')
        assert 'rowGroupKeys(row)' in audience and "api.get('/api/groups')" in audience and 'normalizeKey' in audience
        assert 'groupSet.has(row.group)' not in audience and "_('in a conference')" in audience
        present = (JS / 'present.js').read_text(encoding='utf-8')
        assert "from './audience_dialog.js'" in present and "'/api/presence'" not in present and 'rowGroupKeys' not in present
        assert 'groupSources: groups' in present
        webconf_dialog = (JS / 'webconf_dialog.js').read_text(encoding='utf-8')
        assert "from './audience_dialog.js'" in webconf_dialog
        # an empty audience may be chosen for a conference room, never for a presentation
        assert 'ok.disabled = !allowEmpty && ' in audience and 'allowEmpty = false' in audience
        assert 'allowEmpty: true' in webconf_dialog and 'allowEmpty' not in present
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert "body.dataset.groupSources === 'true'" in project and 'groups: groupSourcesEnabled' in project
        assert not re.search(r'\bdocument\.', (JS / 'groups_model.js').read_text(encoding='utf-8'))   # pure: runs under node

    def test_webconf_wiring(self):
        """The web conference (webconf.js): one iframe fixed over a slot, never moved in the DOM,
        hidden with visibility (alive) while its slot is not shown; the push handed over by
        base.js on every page of a logged-in user outside the presentation iframe; the Webconf tab
        of the project page and the generalised chrome of the terminal windows; the pure model."""
        base = (JS / 'base.js').read_text(encoding='utf-8')
        assert "message.t === 'webconf'" in base and 'webconf.onPush(message)' in base
        guarded = base[base.index('if (body.dataset.login && !framed)'):]
        assert 'webconf.setup()' in guarded and 'setupWebconfDialog()' in guarded
        webconf = (JS / 'webconf.js').read_text(encoding='utf-8')
        assert "from './webconf_model.js'" in webconf and "from './terminal_windows.js'" in webconf
        assert "'camera *; microphone *; display-capture *; fullscreen; autoplay'" in webconf
        assert "id: 'webconf-frame'" in webconf and "visibility = 'hidden'" in webconf
        assert "display = 'none'" not in webconf and 'display: none' not in webconf
        assert "window.open(siteUrl(state.joinUrl), 'sre-webconf-' + state.id, POPUP_FEATURES)" in webconf
        assert "ev.data.t !== 'webconf-left'" in webconf and 'ev.origin !== window.location.origin' in webconf
        assert "new BroadcastChannel(CHANNEL)" in webconf and "'pagehide'" in webconf and "'pageshow'" in webconf
        assert "'sreweb.webconf'" not in webconf                      # the storage key lives in the model
        model = (JS / 'webconf_model.js').read_text(encoding='utf-8')
        assert "STORAGE_KEY = 'sreweb.webconf'" in model
        assert not re.search(r'\b(document|window)\.', model)       # pure: runs under node
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert "case 'webconf': return spectator ? null : createWebconfTab(ctx);" in project
        shut_down = project[project.index('function shutDown()'):project.index('function projectClosed()')]
        assert 'setWebconfTabHost(null)' in shut_down
        select_tab = project[project.index('function selectTab('):project.index('function renderTabBar(')]
        assert '!isListed(id)' in select_tab
        for name in ('function focusView()', 'function getView()'):
            body = project[project.index(name):]
            assert 'tab: sharedTab()' in body[:body.index('\n}\n')], name
        assert "currentTab === 'webconf' ? null : currentTab" in project
        tab = (JS / 'tabs' / 'webconf.js').read_text(encoding='utf-8')
        assert 'setTabHost({' in tab and "from '../webconf.js'" in tab
        windows = (JS / 'terminal_windows.js').read_text(encoding='utf-8')
        assert 'buttons = null' in windows and 'onMove = null' in windows and 'onMove(rect)' in windows
        left = (JS / 'webconf_left.js').read_text(encoding='utf-8')
        assert "t: 'webconf-left'" in left and 'window.location.origin' in left
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert re.search(r'#webconf-frame\s*\{[^{}]*position: fixed', css)
        assert re.search(r'#webconf-frame\.dragging\s*\{[^{}]*pointer-events: none', css)

    def test_private_conversation_wiring(self):
        """The private conversations: the invitation pushed to base.js and shown by
        webconf_invite.js (its answer names the browser tab), the Talk privately button of the
        helper view (talk.js), and what webconf.js does for a private room: nothing announced
        on a switch, the tab the portal names, leaving is ending."""
        base = (JS / 'base.js').read_text(encoding='utf-8')
        assert "message.t === 'webconf-invite'" in base and 'webconfInvite.onPush(message)' in base
        invite = (JS / 'webconf_invite.js').read_text(encoding='utf-8')
        assert "import {TAB} from './webconf.js';" in invite and '{tab: TAB}' in invite
        assert "`/api/webconfs/invitations/${encodeURIComponent(invitation.id)}/${what}`" in invite
        assert "id: 'webconf-invite'" in invite and "new CustomEvent('sre-talk'" in invite
        assert "querySelectorAll('dialog[open]')" in invite          # a modal dialog makes the page inert
        assert not re.search(r'^(const|let) \w+ = _\(', invite, re.M)      # no translation before the catalog
        talk = (JS / 'talk.js').read_text(encoding='utf-8')
        assert "api.post('/api/webconfs/invitations', {login: owner, tab: TAB, host, rln})" in talk
        assert "api.del(`/api/webconfs/invitations/${encodeURIComponent(now.invitation.id)}`)" in talk
        assert "act('leave')" in talk and "'sre-talk'" in talk and "'sre-webconf'" in talk
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert "document.getElementById('talk-student')" in project and 'if (helper && talkButton) {' in project
        assert 'talkButton.hidden = false;' in project
        webconf = (JS / 'webconf.js').read_text(encoding='utf-8')
        assert 'export const TAB = tabId();' in webconf and 'window.sessionStorage' in webconf
        assert 'over(message.switch === true);' in webconf
        act = webconf[webconf.index('export function act('):webconf.index('async function leavePrivate(')]
        assert "M.isPrivate(state) && (type === 'leave' || type === 'left-page')" in act and 'leavePrivate(state.id);' in act
        assert "api.post(`/api/webconfs/${encodeURIComponent(id)}/leave`)" in webconf
        holding = webconf[webconf.index('function holding(room)'):webconf.index('function onChannel(')]
        assert 'M.isPrivate(room) && room.tab' in holding and 'designated(room)' in holding
        assert "channel.postMessage({t: 'who', id, rank: claim.rank})" in holding
        assert 'M.outranks(message.rank, claim.rank)' in webconf
        assert "new CustomEvent('sre-webconf'" in webconf and "'webconf private-room'" in webconf
        dialog = (JS / 'webconf_dialog.js').read_text(encoding='utf-8')
        assert "room.kind === 'private'" in dialog
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        z_index = lambda selector: int(re.search(selector + r'\s*\{[^{}]*z-index:\s*(\d+)', css).group(1))
        # the banner above the conference and the presentation overlay, under the exam end overlay
        assert z_index(r'#webconf-frame') < z_index(r'\.webconf-invite') < z_index(r'#exam-ended')
        assert re.search(r'\.webconf-invite\s*\{[^{}]*position: fixed', css)
        assert re.search(r'\.terminal-window\.private-room > \.terminal-window-title\s*\{[^{}]*--private-bg', css)

    def test_group_names_are_url_encoded(self):
        """Every group name or login put in a path of the groups API goes through encodeURIComponent."""
        for name in ('groups.js', 'group_members.js'):
            text = (JS / name).read_text(encoding='utf-8')
            for match in re.finditer(r'/api/groups/[^`]*?\$\{([^}]*)\}', text):
                assert match.group(1).startswith('encodeURIComponent('), f"{name}: {match.group(0)}"

    def test_every_module_parses(self):
        esprima = pytest.importorskip('esprima')
        modules = js_modules()
        assert len(modules) >= 15
        for module in modules:
            try:
                esprima.parseModule(module.read_text(encoding='utf-8'))
            except esprima.Error as e:   # pragma: no cover - the message names the file
                pytest.fail(f"{module.relative_to(ROOT)}: {e}")

    def test_no_console_log_left(self):
        for module in js_modules():
            assert 'console.log' not in module.read_text(encoding='utf-8'), module.name

    def test_i18n_calls_are_made_at_runtime(self):
        """_() reads the catalog fetched by init(): no translated string at the top level of a
        module (they would be looked up before the catalog is loaded)."""
        for module in js_modules():
            depth = 0
            for line in module.read_text(encoding='utf-8').splitlines():
                stripped = line.split('//')[0]
                if depth == 0 and TRANSLATED_STRING.search(stripped):
                    pytest.fail(f"{module.name}: _() at the module top level: {line.strip()}")
                depth += stripped.count('{') + stripped.count('(') - stripped.count('}') - stripped.count(')')

    def test_presentation_colour_keyed_on_the_body(self):
        """The top bars take --presentation-bg while a presentation is on: the presenter's page
        through the body class present.js sets and removes, the presented page through its
        data-presentation attribute (project.html)."""
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert '--presentation-bg:' in css
        rule = re.search(r'([^{}]*)\{[^{}]*var\(--presentation-bg\)', css)
        assert rule, "no rule uses --presentation-bg"
        selectors = [s.strip() for s in rule.group(1).split(',')]
        for selector in ('body.presenting .topbar', 'body.presenting .project-bar',
                         'body.presenting .presentation-bar', 'body[data-presentation] .project-bar'):
            assert selector in selectors, selector
        present = (JS / 'present.js').read_text(encoding='utf-8')
        assert "classList.add('presenting')" in present and "classList.remove('presenting')" in present

    def test_helper_colour_keyed_on_the_body(self):
        """An instructor's page on a student's project takes --helper-bg on its site bar and
        project bar (body.helping, set by project.js for an instructor who is neither the owner
        nor a spectator); the rule precedes the presentation one, so the presentation colour
        wins while that project is presented."""
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert '--helper-bg:' in css
        rule = re.search(r'([^{}]*)\{[^{}]*var\(--helper-bg\)', css)
        assert rule, "no rule uses --helper-bg"
        selectors = [s.strip() for s in rule.group(1).split(',')]
        assert 'body.helping .topbar' in selectors and 'body.helping .project-bar' in selectors
        assert css.index('var(--helper-bg)') < css.index('var(--presentation-bg)')
        project = (JS / 'project.js').read_text(encoding='utf-8')
        helper = next((l for l in project.splitlines() if l.startswith('const helper =')), None)
        assert helper, "project.js never defines the helper"
        for token in ('isInstructor', '!isOwner', '!spectator'):
            assert token in helper, token
        line = next((l for l in project.splitlines() if "classList.add('helping')" in l), None)
        assert line, "project.js never sets body.helping"
        assert 'if (helper)' in line

    def test_last_archived_evaluation_keyed_on_the_helper(self):
        """The last archived evaluation (numeric, exo scope) is loaded by the Evaluation tab of a
        helper (an instructor on somebody else's project, ctx.helper of project.js), on show and
        on the `evaluated` event; never by the owner's page, instructor or not, which keeps the
        rows of its own self-evaluation (the letters of a lab hiding the marks: an
        owner-instructor saw numbers until 2026-10-30), nor by a spectator's page, which shows
        the table the presenter's page publishes (present.js publishEvaluation → PUT
        .../evaluation → the `evaluation` message of the presentation socket → setTable; the
        spectators of an owner-instructor saw the numbers of the archive until 2026-10-30)."""
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert re.search(r'^const helper = isInstructor && !isOwner && !spectator;$', project, re.M)
        assert re.search(r'^  helper,$', project, re.M), "ctx.helper is not exposed to the tabs"
        evaluated = project[project.index("case 'evaluated':"):]
        evaluated = evaluated[:evaluated.index('break;')]
        assert 'tabs.evaluation.reload()' in evaluated and 'if (tabs.evaluation && ctx.helper)' in evaluated
        assert 'isInstructor' not in evaluated and 'spectator)' not in evaluated
        apply_view = project[project.index('function applyView('):]
        apply_view = apply_view[:apply_view.index('\n}\n')]
        assert 'evaluated' not in apply_view and 'view.answers' in apply_view
        assert "message.t === 'evaluation'" in project and 'applyEvaluation(message.evaluation)' in project
        assert 'getEvaluation: () =>' in project and 'tabs.evaluation.getTable()' in project
        assert 'presenter.publishEvaluation()' in project
        evaluation = (JS / 'tabs' / 'evaluation.js').read_text(encoding='utf-8')
        show = evaluation[evaluation.index('show() {'):]
        show = show[:show.index('hide() {')]
        assert 'loadLast()' in show and 'ctx.helper && !lastLoaded' in show and 'spectator' not in show
        assert 'isInstructor' not in evaluation and 'getTable()' in evaluation and 'setTable(' in evaluation
        present = (JS / 'present.js').read_text(encoding='utf-8')
        assert 'function publishEvaluation()' in present and "'/evaluation'" in present
        assert 'const counters = {answers: 0};' in present
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert 'const helper = Boolean(ctx.helper);' in terminals

    def test_shared_terminals_only_on_devices_open_to_the_student(self):
        """A terminal an instructor opens on a device the student may not open themself (a closed
        machine or switch, a hidden machine) is made private by the agent whatever the page asks
        (security review finding 5): the page greys the shared kind of the selects for such a
        device and retitles a terminal the ready frame reports private."""
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert 'function openToStudent(device)' in terminals
        assert 'return Boolean(!device.hidden && (device.allow_connection || debug));' in terminals
        assert "option.disabled = !canOpen(device) || (prefix === 'shared:' && !openToStudent(device));" in terminals
        assert "option.title = _('Closed to the student: private terminal only');" in terminals
        assert 'if (info.private && !entry.private) {' in terminals
        assert "setTitle(entry, format(_('{title} (private)'), {title: entry.title}));" in terminals
        app = (ROOT / 'src' / 'sreweb' / 'agent' / 'app.py').read_text(encoding='utf-8')
        assert 'if privileged and not access.device_open_to_students(project.info, device):' in app
        assert "'private': session.private" in app

    def test_display_clipboard_received_by_the_owner_only(self):
        """The X selection of a project's desktop is set by any X client of its containers: the
        Display tab writes it into the textarea and the browser's clipboard on the owner's page
        only (security review finding 4); a helping instructor can still send text."""
        display = (JS / 'tabs' / 'display.js').read_text(encoding='utf-8')
        guard = display.index('if (!spectator && ctx.isOwner) {')
        listener = display.index("session.addEventListener('clipboard'")
        write = display.index('navigator.clipboard.writeText(')
        assert guard < listener < write
        assert display.count("addEventListener('clipboard'") == 1 and display.count('writeText(') == 1
        assert "ctx.isOwner ? _('Text to paste into the X desktop, or received from it') : _('Text to paste into the X desktop')" in display
        assert "rfb.clipboardPasteFrom(clipboard.value)" in display      # sending stays for everybody but a spectator

    def test_terminal_links_open_on_the_owners_page_only(self):
        """The OSC 8 hyperlinks of a terminal's output (the student's containers print them)
        open, http(s) only and after a confirm naming the target, on the owner's page only; a
        helping instructor's or a spectator's page keeps them inert (security review, first Low
        finding): xterm.js gets a linkHandler instead of its default confirm + window.open."""
        terminal = (JS / 'terminal.js').read_text(encoding='utf-8')
        assert 'linkHandler: this.linkHandler(links),' in terminal
        handler = terminal[terminal.index('  linkHandler(links) {'):terminal.index('  constructor(')]
        assert 'allowNonHttpProtocols: false,' in handler
        assert "if (!links || !/^https?:\\/\\//i.test(uri)) {" in handler
        assert "window.confirm(_('Open this link in a new tab?') + '\\n\\n' + uri)" in handler
        assert "window.open(uri, '_blank', 'noopener,noreferrer');" in handler
        assert 'container.title = uri;' in handler and "container.title = '';" in handler
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert 'links: Boolean(ctx.isOwner) && !spectator,' in terminals

    def test_focus_colour_keyed_on_the_body(self):
        """While an instructor focuses a student on the project, both pages take --focus-bg on
        their top bars (body.focusing on the instructor's page, body.focused on the student's,
        both set by focus.js), a colour of its own, different from the helper colour the
        instructor's page has otherwise; its rule comes after the helper rule (same specificity:
        it wins while the mode is on) and before the presentation rule (the lavender still
        wins while the project is presented)."""
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        tokens = dict(re.findall(r'(--[a-z-]+-bg):\s*(#[0-9a-fA-F]+)', css))
        assert '--focus-bg' in tokens and tokens['--focus-bg'].lower() != tokens['--helper-bg'].lower()
        rule = re.search(r'([^{}]*)\{[^{}]*var\(--focus-bg\)', css)
        assert rule, "no rule uses --focus-bg"
        selectors = [s.strip() for s in rule.group(1).split(',')]
        for selector in ('body.focusing .topbar', 'body.focusing .project-bar',
                         'body.focused .topbar', 'body.focused .project-bar'):
            assert selector in selectors, selector
        assert css.index('var(--helper-bg)') < css.index('var(--focus-bg)') < css.index('var(--presentation-bg)')
        focus = (JS / 'focus.js').read_text(encoding='utf-8')
        for cls in ('focusing', 'focused'):
            assert f"classList.add('{cls}')" in focus and f"classList.remove('{cls}')" in focus, cls

    def test_pool_state_colours_tell_off_from_disabled(self):
        """The State cell of the Pool page: a host whose agent does not answer (off) and a host
        taken out of the pool by hand (disabled) have each a background of their own, so that
        the two are told apart at a glance (both were the same grey): a rule and a colour token
        each, the values different from each other and from the green / amber of the other
        states."""
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        tokens = dict(re.findall(r'(--[a-z-]+-bg):\s*(#[0-9a-fA-F]+)', css))
        rules = {}
        for cls in ('off', 'disabled'):
            rule = re.search(r'([^{}]*\.state\.%s\b[^{}]*)\{([^{}]*)\}' % cls, css)
            assert rule, f"no rule for td.state.{cls}"
            token = re.search(r'background(?:-color)?:\s*var\((--[a-z-]+-bg)\)', rule.group(2))
            assert token, f"td.state.{cls} has no background token"
            assert token.group(1) in tokens, token.group(1)
            rules[cls] = (rule.group(1).strip(), token.group(1))
        assert rules['off'][0] != rules['disabled'][0], "one selector list for both states"
        colours = {cls: tokens[token].lower() for cls, (_, token) in rules.items()}
        assert colours['off'] != colours['disabled']
        for other in ('--ok-bg', '--debug-bg'):
            assert colours['off'] != tokens[other].lower() and colours['disabled'] != tokens[other].lower(), other

    def test_pool_button_tones(self):
        """The buttons of a host (pool.js) and the bulk ones of the bar (pool.html) carry a tone
        class: Enable the green of the Connect buttons (ok, --ok-bg), Wake a lighter green
        (ok-light, --ok-light-bg, a tint of its own), Disable and Power off the red text of danger;
        the green rules come after button:hover so the colour stays under the mouse."""
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        tokens = dict(re.findall(r'(--[a-z-]+-bg):\s*(#[0-9a-fA-F]+)', css))
        assert tokens['--ok-light-bg'].lower() != tokens['--ok-bg'].lower()
        for cls, token in (('ok', '--ok-bg'), ('ok-light', '--ok-light-bg')):
            rule = re.search(r'([^{}]*)\{[^{}]*var\(%s\)[^{}]*\}' % token, css[css.index(f'button.{cls} '):])
            assert rule and f'button.{cls}' in [s.strip() for s in rule.group(1).split(',')], f"no rule for button.{cls}"
            assert css.index('button:hover') < css.index(f'button.{cls} ')
        pool = (JS / 'pool.js').read_text(encoding='utf-8')
        # the Enable of a disabled host (with a tooltip when it drains: it cancels the drain)
        assert "actionButton(row, 'enable', _('Enable'), {tone: 'ok'," in pool
        assert "actionButton(row, 'wake', _('Wake'), {tone: 'ok-light'," in pool
        assert "actionButton(row, 'disable', _('Disable'), {tone: 'danger'})" in pool
        html = render('pool.html', instructor=True)
        for action, cls in (('enable', 'ok'), ('wake', 'ok-light'), ('disable', 'danger'), ('poweroff', 'danger')):
            assert re.search(r'<button[^>]*data-action="%s"[^>]*class="%s"' % (action, cls), html), action

    def test_pool_preload_of_the_images(self):
        """The preload of the Docker images on the Pool page: a button of the bar only (the rows
        keep their four buttons), the flag of each host (queued, preloading 2/5, failed, with the
        image or the error as tooltip), the reasons the action does not apply, the status line."""
        pool = (JS / 'pool.js').read_text(encoding='utf-8')
        for text in ("case 'preload':", "_('preload queued')", "_('preloading {current}/{total}')", "_('preloading')",
                     "_('preload failed')", "title: flagsTitle(row)", "_('already queued')", "_('already preloading')",
                     "_('the agent does not know the preload (older version)')", "isNumber(s.max_preloads)"):
            assert text in pool, text
        assert "actionButton(row, 'preload'" not in pool
        html = render('pool.html', instructor=True)
        assert re.search(r'<button[^>]*data-action="preload"[^>]*>Preload images</button>', html)
        assert html.index('data-action="poweroff"') < html.index('data-action="preload"')

    def test_pool_prune_of_the_old_images(self):
        """The removal of the images no lab uses on the Pool page: a button of the bar only,
        after Preload images and red like the others that take something away, asked to be
        confirmed; the flag of each host and what its tooltip adds, the reasons the action does
        not apply, the message at the end, the status line."""
        pool = (JS / 'pool.js').read_text(encoding='utf-8')
        for text in ("case 'prune-images':", "_('removing old images')", "_('prune failed')",
                     "_('{n} old image(s) removed')", "_('{size} freed')", "_('{n} not removed')",
                     "_('the agent does not know the removal of the old images (older version)')",
                     "_('already removing its old images')", "_('the images are being preloaded')",
                     "if (action === 'prune-images' && !window.confirm(pruneQuestion(rows.map((row) => row.name)))) {",
                     "announcePrunes(state.rows, Array.isArray(rows) ? rows : []);",
                     "_('old images: being removed on {running} host(s), {failed} failed')"):
            assert text in pool, text
        assert "actionButton(row, 'prune-images'" not in pool
        # the question is one literal: the tool that collects the strings reads no sum of two
        question = next(line for line in pool.splitlines() if "_('Remove the old images of {name}?" in line)
        assert question.rstrip().endswith("downloads its image again.'),")
        html = render('pool.html', instructor=True)
        assert re.search(r'<button[^>]*data-action="prune-images"[^>]*class="danger"[^>]*>Prune old images</button>', html)
        assert html.index('data-action="preload"') < html.index('data-action="prune-images"') \
            < html.index('data-action="priority"')
        from sreweb.i18n import translator
        for language, label in (('fr', 'Supprimer les anciennes images'), ('de', 'Alte Images entfernen')):
            html = render('pool.html', instructor=True, language=language, _=translator(language, [ROOT / 'locale']))
            assert f'>{label}</button>' in html, language

    def test_focus_never_names_a_private_terminal(self):
        """The terminal sub-tab a focus shares is taken from focusTarget() of the terminals tab,
        which leaves a private terminal out (the student must not see nor join an instructor's
        private terminal), and focusSession() joins no private session."""
        project = (JS / 'project.js').read_text(encoding='utf-8')
        line = next((l for l in project.splitlines() if l.strip().startswith('terminal:')), None)
        assert line and 'focusTarget()' in line and 'getView' not in line, line
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert 'function focusTarget()' in terminals and 'function isPrivate(entry)' in terminals
        target = terminals[terminals.index('function focusTarget()'):terminals.index('function focusSession(')]
        assert '!isPrivate(entry)' in target
        session = terminals[terminals.index('function focusSession('):terminals.index('function autoJoin(')]
        assert '!r.private' in session and session.index('!r.private') < session.index('join(r)')
        # the live list of a student never offers a private session
        live = terminals[terminals.index('function renderLive()'):terminals.index('function openNew(')]
        assert '!r.private || ctx.isInstructor' in live

    def test_answers_editable_by_an_instructor(self):
        """An instructor on a student's project writes the answers like the student (the agent
        keeps the student's metadata): no script carries a read-only flag of the answers any
        more; a spectator of a presentation still reads them (ctx.answersReadonly())."""
        for path in sorted(JS.rglob('*.js')):
            if 'vendor' not in path.parts:
                assert 'answers_readonly' not in path.read_text(encoding='utf-8'), path
        project = (JS / 'project.js').read_text(encoding='utf-8')
        readonly = project[project.index('answersReadonly() {'):]
        assert readonly[:readonly.index('}')].strip().endswith('return spectator;')
        questions = (JS / 'tabs' / 'questions.js').read_text(encoding='utf-8')
        changed = questions[questions.index('function changed('):questions.index('async function flush(')]
        assert 'ctx.answersReadonly()' in changed
        assert 'control.disabled = true' in questions[questions.index('function setReadonly('):]

    def test_presentation_follows_the_scroll(self):
        """The spectators follow the position inside the tab shown: the view carries `scroll`
        (what the current tab's getScroll() reports: the anchor of a scrolling pane, scroll.js,
        or the viewBox of a schema), applied by the same tab on a spectator's page once the
        pane is shown (after selectTab); the presenter's page publishes on every scroll event
        of a pane (one capturing listener: scroll events do not bubble) and on every change of
        the schema's viewBox, through ctx.onScroll, never through ctx.onViewChange (the focus
        does not share the scroll); present.js follows a scroll in progress (a maximum wait)
        and sends nothing when the view is the one last sent."""
        project = (JS / 'project.js').read_text(encoding='utf-8')
        get_view = project[project.index('function getView()'):project.index('async function load()')]
        assert 'scroll: current && current.getScroll ? current.getScroll() : null' in get_view
        apply_view = project[project.index('function applyView('):project.index('function onEvent(')]
        assert 'selectTab(view.tab);' in apply_view
        assert apply_view.index('selectTab(view.tab);') < apply_view.index('current.setScroll(view.scroll || null)')
        hooks = project[project.index('if (!spectator) {'):project.index('// -- tabs')]
        assert 'ctx.onScroll = () => {' in hooks and 'presenter.schedule()' in hooks
        assert "panes.addEventListener('scroll', () => ctx.onScroll(), {capture: true, passive: true})" in hooks
        on_view_change = hooks[hooks.index('ctx.onViewChange = () => {'):hooks.index('ctx.onEvaluated')]
        assert 'focus.schedule()' in on_view_change and 'onScroll' not in on_view_change
        present = (JS / 'present.js').read_text(encoding='utf-8')
        assert 'const PUBLISH_MAX_DELAY = ' in present
        publish = present[present.index('async function publish()'):present.index('// -- presenting')]
        assert 'if (key === lastKey) {' in publish and publish.index('await inFlight;') < publish.index('lastKey = key;')
        focus = (JS / 'focus.js').read_text(encoding='utf-8')
        keys = next(l for l in focus.splitlines() if l.startswith('const VIEW_KEYS = '))
        assert 'scroll' not in keys
        # every tab with a position of its own
        for name in ('informations', 'machines', 'networks', 'states', 'evaluation', 'log', 'questions', 'schema'):
            tab = (JS / 'tabs' / f'{name}.js').read_text(encoding='utf-8')
            assert "from '../scroll.js'" in tab or 'function getScroll()' in tab, name
            assert 'paneScroll(' in tab or ('getScroll' in tab and 'setScroll' in tab), name
        # (the Data tab of a debug project: nothing of its pane is told to anybody)
        for name in ('terminals', 'display', 'data'):
            assert 'getScroll' not in (JS / 'tabs' / f'{name}.js').read_text(encoding='utf-8'), name
        schema = (JS / 'tabs' / 'schema.js').read_text(encoding='utf-8')
        assert 'new SvgPanZoom(view, {onChange: () => {' in schema and 'ctx.onScroll()' in schema
        panzoom = (JS / 'svgpanzoom.js').read_text(encoding='utf-8')
        assert 'setView(box) {' in panzoom
        apply = panzoom[panzoom.index('apply() {'):panzoom.index('setView(box) {')]
        assert 'this.onChange()' in apply

    def test_presentation_shows_the_pointer_and_the_selection(self):
        """The spectators see the presenter's mouse pointer and selection (pointer.js): the pointer
        as text frames of the presenter's presentation socket ({t: 'pointer'}, parsed by the portal
        for the presenter only, applied by setPointer), the selection as the `selection` key of the
        view (applied after the terminals it may name are joined); the pure helpers (the paths of
        child indices, the rows of a terminal counted from the bottom) live in pointer_model.js,
        DOM-free; the terminals tab gives the terminal under the mouse and the one of a session and
        tells the hook of every change of a terminal's selection; a read-only terminal draws the
        applied selection in the presentation colour; the pointer element lets the mouse through
        and sits over the terminal windows, under the exam overlay and the toasts."""
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert "message.t === 'pointer'" in project and 'pointerView.setPointer(focusIncoming(message.pointer))' in project
        get_view = project[project.index('function getView()'):project.index('async function load()')]
        assert 'selection: pointerTracker ? pointerTracker.getSelection() : null' in get_view
        apply_view = project[project.index('function applyView('):project.index('function onEvent(')]
        assert 'pointerView.setSelection(view.selection || null)' in apply_view
        assert apply_view.index('terminals.setView(') < apply_view.index('pointerView.setSelection(')
        hooks = project[project.index('if (!spectator) {'):project.index('// -- tabs')]
        assert 'ctx.onSelectionChange = (remoteId, term) => {' in hooks
        assert "from './pointer.js'" in project and 'pointerView.destroy()' in project
        present = (JS / 'present.js').read_text(encoding='utf-8')
        for token in ('tracker.attach({', 'tracking.detach()', 'tracking.resend()', 'onSelection: schedule'):
            assert token in present, token
        events = (JS / 'events.js').read_text(encoding='utf-8')
        assert '  send(obj) {' in events and 'readyState !== WebSocket.OPEN' in events
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        for token in ('function terminalAt(element)', 'function terminalByRemote(remoteId)', 'if (ctx.onSelectionChange) {',
                      'session.term.onSelectionChange('):
            assert token in terminals, token
        assert 'getScroll' not in terminals
        terminal = (JS / 'terminal.js').read_text(encoding='utf-8')
        assert 'selectionInactiveBackground' in terminal and 'themeFor(scheme, this.readonly)' in terminal
        # the size the box took while the socket was connecting is sent once it is open: the pty,
        # and so a spectator's grid, has the size of the presenter's terminal
        opened = terminal[terminal.index("socket.addEventListener('open', () => {"):terminal.index("socket.addEventListener('message'")]
        assert 'this.size.cols !== query.cols || this.size.rows !== query.rows' in opened and "t: 'resize'" in opened
        pointer = (JS / 'pointer.js').read_text(encoding='utf-8')
        assert "from './pointer_model.js'" in pointer
        for token in ('export function createPointerTracker(', 'export function createPointerView(', "closest('.xterm')",
                      'CSS.highlights', 'caretPositionFromPoint', 'caretRangeFromPoint', 'onWriteParsed'):
            assert token in pointer, token
        assert not re.search(r'\b(document|window)\.', (JS / 'pointer_model.js').read_text(encoding='utf-8'))
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        rule = re.search(r'^#presenter-pointer \{([^}]*)\}', css, re.M)
        assert rule and 'position: fixed' in rule.group(1) and 'pointer-events: none' in rule.group(1)
        z = int(re.search(r'z-index: (\d+)', rule.group(1)).group(1))
        assert 10 < z < 1100
        assert '::highlight(presenter-selection)' in css
        routes = (ROOT / 'src' / 'sreweb' / 'portal' / 'routes.py').read_text(encoding='utf-8')
        assert routes.index('if presenter and msg.type == WSMsgType.TEXT:') < routes.index("frame.get('t') == 'pointer'")

    def test_focus_shows_the_pointer_and_the_selection(self):
        """While an instructor focuses a student on the project, the student's page shows the
        instructor's pointer and selection as a spectator's page shows the presenter's: the
        tracker serves a presentation and a focus at once (attach()), the instructor's page
        sends both on its focus socket through the filter of project.js (nothing of a private
        terminal, nothing located in a text shown with the instructor fragments, a tab named by
        its id), the student's page draws them with a pointer view of its own, gone with the
        focus; the portal relays the leader's frames only."""
        pointer = (JS / 'pointer.js').read_text(encoding='utf-8')
        tracker = pointer[pointer.index('export function createPointerTracker('):pointer.index('export function createPointerView(')]
        assert 'function attach({send, onSelection = null})' in tracker and 'const consumers = new Set()' in tracker
        assert 'return {attach, terminalSelection, getSelection};' in tracker
        assert 'if (consumers.size === 1) {\n      install();' in tracker and 'if (consumers.size === 0) {\n          uninstall();' in tracker
        focus = (JS / 'focus.js').read_text(encoding='utf-8')
        for token in ("socket.send({t: 'pointer', pointer: outgoing(locator)})", 'outgoing(tracker.getSelection())',
                      "socket.send({t: 'selection', selection})", 'tracker.attach({send: sendPointer, onSelection: sendSelection})',
                      'tracking.detach()', 'tracking.resend()', 'pointerView = createPointerView(message.instructor',
                      'pointerView.setPointer(message.pointer ? incoming(message.pointer) : null)',
                      'pointerView.setSelection(message.selection || null)', 'pointerView.destroy()', 'MAX_SELECTION_BYTES'):
            assert token in focus, token
        assert "'selection'" not in focus[focus.index('const VIEW_KEYS'):focus.index('\n', focus.index('const VIEW_KEYS'))]
        project = (JS / 'project.js').read_text(encoding='utf-8')
        outgoing = project[project.index('function focusOutgoing('):project.index('function focusIncoming(')]
        assert 'terminal && !terminal.private ? item : null' in outgoing
        assert 'state.instructorView && INSTRUCTOR_VIEW_TABS.includes(item.tab)' in outgoing
        assert '{...item, button: id}' in outgoing
        # nothing of the pane of the Data tab (the secrets of a lab) to the student of a focus nor to
        # the spectators of a presentation: decided before any other rule of a pane
        assert "const UNPUBLISHED_TABS = ['data'];" in project
        dropped = 'if (UNPUBLISHED_TABS.includes(item.tab)) {\n    return null;\n  }'
        assert dropped in outgoing and outgoing.index(dropped) < outgoing.index('INSTRUCTOR_VIEW_TABS.includes')
        presented = project[project.index('function presentOutgoing('):project.index('function getView()')]
        assert dropped in presented and presented.index(dropped) < presented.index('pane.spectatorPath')
        incoming = project[project.index('function focusIncoming('):project.index('function makePointerView(')]
        assert 'button.dataset.tab === locator.button' in incoming
        created = project[project.index('focus = createFocus(ctx, {'):project.index('async function main()')]
        assert 'tracker: isInstructor && !isOwner ? pointerTracker : null' in created
        assert 'outgoing: focusOutgoing, incoming: focusIncoming, createPointerView: makePointerView' in created
        # the tracker of any instructor's page, with or without the Present button
        assert 'if (isInstructor && !spectator) {\n' in project and 'if (pointerTracker && presentButton && presentationBar) {' in project
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert terminals.count('private: isPrivate(entry)}') == 2
        events = (JS / 'events.js').read_text(encoding='utf-8')
        assert 'if (this.onOpen) {' in events
        routes = (ROOT / 'src' / 'sreweb' / 'portal' / 'routes.py').read_text(encoding='utf-8')
        ws = routes[routes.index('async def api_focus_ws('):routes.index('# -- web conferences (BigBlueButton)')]
        assert 'if leader and msg.type == WSMsgType.TEXT:' in ws and 'max_msg_size=FOCUS_MAX_FRAME' in ws
        assert 'self.focuses.set_pointer(' in ws and 'self.focuses.set_selection(' in ws and 'self.focuses.instructor_left(' in ws

    def test_focus_switch_opens_no_terminal(self):
        """The terminals tab shown for the first time opens a terminal on the first open device
        (as the Qt GUI), unless a focus brought the page there (autoOpen false): the instructor
        opening a terminal (a private one, say) must not make the student's page open one of
        its own, which looked like the private terminal shown to the student."""
        project = (JS / 'project.js').read_text(encoding='utf-8')
        apply_view = project[project.index('function applyFocusView('):project.index('function getView()')]
        assert 'selectTab(view.tab, {autoOpen: false})' in apply_view
        assert 'tabs[id].show(options)' in project
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        show = terminals[terminals.index('show({autoOpen = true} = {})'):terminals.index('hide() {}')]
        assert '} else if (autoOpen) {' in show and 'openNew(first.name)' in show
        assert show.index('autoJoin()') < show.index('else if (autoOpen)')     # the helper still joins

    def test_empty_projects_page_shows_the_logo(self):
        """Without a running project the Projects page shows the SRE logo in large, as the Qt GUI
        does when no project is open (its _LogoWidget paints graphics/sysreseval.svg scaled to the
        window, aspect ratio kept, centred): the same file copied under web/static/img/, an
        element projects.js shows instead of the empty list on every poll, sized by CSS to the
        space left under the toolbar."""
        logo = STATIC / 'img' / 'sysreseval.svg'
        assert logo.read_bytes() == (ROOT / 'graphics' / 'sysreseval.svg').read_bytes()
        projects = (JS / 'projects.js').read_text(encoding='utf-8')
        assert "document.getElementById('no-project')" in projects
        assert 'logo.hidden = !empty' in projects and 'list.hidden = empty' in projects
        assert 'No running project.' not in projects
        error_path = projects[projects.index('} catch (e) {'):projects.index("class: 'error'")]
        assert 'logo.hidden = true' in error_path and 'list.hidden = false' in error_path
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        box = re.search(r'\.empty-logo\s*\{([^{}]*)\}', css)
        assert box and 'flex: 1' in box.group(1) and 'align-items: center' in box.group(1) \
            and 'justify-content: center' in box.group(1)
        img = re.search(r'\.empty-logo img\s*\{([^{}]*)\}', css)
        assert img and 'object-fit: contain' in img.group(1)

    def test_projects_cards_say_the_mode(self):
        """An instructor's cards of the Projects page say the mode of each project (Standard /
        Instructor mode / Debug mode: the words of the Project mode radios of the Open page, from
        the `debug_project` / `instructor_mode` flags of the rows of GET /api/projects), the two
        non-standard modes also as a translated, coloured suffix of the title; a student's
        projects are all standard, their cards have no Mode line. The suffix was an English-only
        CSS ::after before (2026-11-09)."""
        projects = (JS / 'projects.js').read_text(encoding='utf-8')
        assert "const isInstructor = document.body.dataset.instructor === 'true';" in projects
        assert 'function modeOf(project)' in projects and 'if (project.debug_project)' in projects
        for text in ("_('Mode: ')", "_('Standard')", "_('Instructor mode')", "_('Debug mode')",
                     "_('debug')", "_('instructor')"):
            assert text in projects, text
        assert 'if (isInstructor) {' in projects and "{class: 'mode ' + mode}" in projects
        open_html = (TEMPLATES / 'open.html').read_text(encoding='utf-8')
        for word in ('Standard', 'Instructor mode', 'Debug mode'):   # the same words as the radios
            assert f'{{{{ _("{word}") }}}}' in open_html, word
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert '(debug)' not in css and '--instructor-color:' in css
        assert '.card h2 .mode { font-weight: normal; }' in css
        assert '.card .mode.debug { color: var(--closed-color); }' in css
        assert '.card .mode.instructor { color: var(--instructor-color); }' in css

    def test_floating_terminal_windows(self):
        """A terminal floats over the page in a window (terminal_windows.js: the chrome, the drag
        by the title bar, the geometry as fractions of #panes), the Connect buttons of the
        Machines / Networks tabs open one without leaving their tab, the terminals tab owns every
        session, docked or in a window (the ⧉ of a sub-tab and the dock button of a window move the
        same xterm, told by moved()), the presenter's view carries the geometry of the windows for
        the spectators' read-only ones, a focus shares the terminal last gone to; the layer sits
        under the toasts and the overlays and lets the clicks between the windows through."""
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert "from '../terminal_windows.js'" in terminals and 'overlay: windows.element' in terminals
        for name in ('undock', 'dock'):
            body = terminals[terminals.index(f'function {name}('):]
            assert 'entry.session.moved()' in body[:body.index('\n  }\n')], name
        get_view = terminals[terminals.index('function getView()'):terminals.index('function setView(')]
        assert 'floating' in get_view and 'lastFocused' in get_view
        set_view = terminals[terminals.index('function setView('):terminals.index('function focusTarget()')]
        assert 'parseFloating(o.floating)' in set_view and 'setFractions(' in set_view
        target = terminals[terminals.index('function focusTarget()'):terminals.index('function focusSession(')]
        assert 'lastFocused' in target
        project = (JS / 'project.js').read_text(encoding='utf-8')
        start = project.index('openTerminal(device) {')
        open_terminal = project[start:project.index('selectTab,', start)]
        assert 'openWindow(' in open_terminal and 'selectTab' not in open_terminal
        assert 'panes.append(created.overlay)' in project
        for name in ('machines', 'networks'):
            assert 'ctx.openTerminal(' in (JS / 'tabs' / f'{name}.js').read_text(encoding='utf-8'), name
        windows = (JS / 'terminal_windows.js').read_text(encoding='utf-8')
        assert 'setPointerCapture(' in windows and 'clampRect(' in windows and 'readonly' in windows
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        layer = re.search(r'\.terminal-windows\s*\{([^{}]*)\}', css).group(1)
        assert 'pointer-events: none' in layer
        z_index = lambda selector: int(re.search(selector + r'\s*\{[^{}]*z-index:\s*(\d+)', css).group(1))
        # the web conference above the presentation overlay (a spectator talks while watching),
        # under the exam end overlay; the toasts above every overlay
        assert z_index(r'\.terminal-windows') < z_index(r'#presentation-overlay') < z_index(r'#webconf-layer')
        assert z_index(r'#webconf-layer') < z_index(r'#webconf-frame') < z_index(r'#exam-ended') < z_index(r'\.toasts')
        assert re.search(r'\.terminal-window\.readonly\s*\{[^{}]*resize: none', css)
        focus = (JS / 'focus.js').read_text(encoding='utf-8')
        assert "const VIEW_KEYS = ['tab', 'terminal', 'question'];" in focus     # no geometry in a focus

    def test_the_active_terminal_is_marked(self):
        """The sub-tab shown is tinted with an accent line (the white of before on an almost
        white bar was hard to find), and the window of the terminal last gone to is marked
        active: a sub-tab or a window chosen, a press or the keyboard focus in a terminal; a
        spectator's mark follows the presenter's view, never its own clicks.  The browser side
        is in tests/test_web_terminal_browser.py."""
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        selected = re.search(r'\.terminal-tabs \[role="tab"\]\[aria-selected="true"\]\s*\{([^{}]*)\}', css).group(1)
        for declaration in ('background: var(--selected-bg);', 'border-color: var(--accent);',
                            'box-shadow: inset 0 -3px 0 var(--accent);', 'font-weight: bold;'):
            assert declaration in selected, declaration
        window = re.search(r'\.terminal-window\.active\s*\{([^{}]*)\}', css).group(1)
        assert 'border-color: var(--accent);' in window
        title = re.search(r'\.terminal-window\.active > \.terminal-window-title\s*\{([^{}]*)\}', css).group(1)
        assert 'background: var(--selected-bg);' in title and 'var(--accent)' in title
        windows = (JS / 'terminal_windows.js').read_text(encoding='utf-8')
        set_active = windows[windows.index('setActive(on) {'):]
        assert "win.classList.toggle('active', Boolean(on));" in set_active[:set_active.index('},')]
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        focused = terminals[terminals.index('function focused(entry) {'):terminals.index('function markActive() {')]
        assert focused.index('lastFocused = entry.id;') < focused.index('markActive();') < focused.index('notify();')
        mark = terminals[terminals.index('function markActive() {'):terminals.index('function remoteOf(')]
        assert 'entry.win.setActive(entry.id === lastFocused);' in mark
        open_new = terminals[terminals.index('function openNew('):terminals.index('function join(')]
        activate = open_new[open_new.index('const activate = () => {'):open_new.index("box.addEventListener('focusin', activate);")]
        assert 'if (!spectator && lastFocused !== entry.id) {' in activate
        assert "box.addEventListener('pointerdown', activate);" in activate
        undock = terminals[terminals.index('function undock('):terminals.index('function dock(')]
        assert 'onFocus: spectator ? null : () => focused(entry),' in undock
        set_view = terminals[terminals.index('function setView('):terminals.index('function focusTarget()')]
        assert 'lastFocused = null;' in set_view and 'markActive();' in set_view

    def test_terminals_survive_the_page(self):
        """A terminal session is kept by the agent after its last browser left: the × of a sub-tab
        or a window sends the close frame (the session ends at once), the plain close of a page
        shut down does not; the page joins the user's own sessions again at its first list, before
        the first tab is shown (no terminal opened on top), where they were on this browser (the
        layouts kept in localStorage, read and written under try/catch)."""
        terminal = (JS / 'terminal.js').read_text(encoding='utf-8')
        close = terminal[terminal.index('close({end = false} = {}) {'):]
        assert "socket.send(JSON.stringify({t: 'close'}))" in close[:close.index('this.term.dispose()')]
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        close_session = terminals[terminals.index('function closeSession('):terminals.index('function undock(')]
        assert 'entry.session.close({end: true})' in close_session
        close_all = terminals[terminals.index('closeAll() {'):terminals.index('getView,')]
        assert 'entry.session.close()' in close_all and 'end: true' not in close_all
        resume = terminals[terminals.index('function resumeOwn()'):terminals.index("return {\n    id: 'terminals'")]
        assert 'r.created_by !== ctx.login' in resume and 'parseFloating(layout.floating)' in resume
        assert 'if (resumed || spectator) {' in resume
        set_sessions = terminals[terminals.index('setSessions(list) {'):terminals.index('openWindow(name) {')]
        assert set_sessions.index('remote = ') < set_sessions.index('resumeOwn();') < set_sessions.index('autoJoin();')
        assert "const LAYOUT_KEY = 'sreweb.terminal_layouts';" in terminals
        for name in ('function loadLayouts()', 'function saveLayouts()'):
            body = terminals[terminals.index(name):]
            assert 'try {' in body[:body.index('\n  }\n')], name
        project = (JS / 'project.js').read_text(encoding='utf-8')
        apply_project = project[project.index('function applyProject('):project.index('function updateSchemaPdfLink()')]
        assert apply_project.index('tabs.terminals.setSessions(state.terminals)') < apply_project.index('selectTab(project.tabs[0])')
        # a page navigated away from stays in the browser's back/forward cache with its sockets open:
        # closed on pagehide (the sessions linger), joined again on a pageshow from the cache
        hide = terminals[terminals.index("window.addEventListener('pagehide'"):terminals.index("window.addEventListener('pageshow'")]
        assert 'entry.session.disconnect()' in hide and 'saveLayouts()' in hide
        show = terminals[terminals.index("window.addEventListener('pageshow'"):]
        assert 'event.persisted' in show[:show.index('});')] and 'entry.session.rejoin()' in show[:show.index('});')]
        assert 'rejoin() {' in terminal and 'disconnect() {' in terminal



SAVES_MODEL_RUNNER = """\
import {formatSize, formatSpace, labLabel, groupsLabel, ownerLabel, split, matches, sortSaves,
        quotaLabel} from './saves_model.js';

const input = JSON.parse(process.argv[2]);
const ids = (saves) => saves.map((save) => save.id);
const parts = split(input.saves);
process.stdout.write(JSON.stringify({
  sizes: input.sizes.map(formatSize),
  spaces: input.spaces.map(formatSpace),
  labs: input.saves.map(labLabel),
  groups: input.saves.map(groupsLabel),
  owners: input.saves.map(ownerLabel),
  split: {mine: ids(parts.mine), shared: ids(parts.shared), others: ids(parts.others)},
  matches: input.filters.map((filter) => ids(input.saves.filter((save) => matches(save, filter)))),
  sorts: input.sorts.map((sort) => ids(sortSaves(input.saves, sort))),
  defaultSort: ids(sortSaves(input.saves)),
  quotas: input.quotas.map(quotaLabel),
  nothing: [ids(sortSaves(null)), split(null), matches({}, 'x'), matches({}, '')],
}));
"""


class TestSavesModel:
    """The pure helpers of saves_model.js: what the Saved projects page shows of ``GET
    /api/saves`` (the three tables, the filter, the sorts, the sizes), run by the ``js`` runtime."""

    def test_rows(self, tmp_path, js):
        runner = js_project(tmp_path, SAVES_MODEL_RUNNER, 'saves_model.js', 'i18n.js', 'groups_model.js',
                            'table_sort.js')
        saves = [
            {'id': 'a', 'owner': 'alice', 'fullname': 'Alice Martin', 'group': '1A', 'lab': 'sre/dhcp.py',
             'lab_title': {'en': 'DHCP', 'fr': 'Le DHCP'}, 'comment': 'after part 2', 'saved_at': '2026-11-23T10:00:00+00:00',
             'size': 2048, 'shared_with': ['department:1A', 'custom:TP lundi'], 'mine': True, 'shared_with_me': False},
            {'id': 'b', 'owner': 'bob', 'fullname': '', 'group': '2B', 'lab': 'sre/ospf.py', 'lab_title': None,
             'comment': '', 'saved_at': '2026-11-24T09:00:00+00:00', 'size': 5 * 1024 * 1024, 'shared_with': ['1A'],
             'mine': False, 'shared_with_me': True},
            {'id': 'c', 'owner': 'carol', 'fullname': 'Carol Zed', 'group': '', 'lab': 'sre/dhcp.py', 'lab_title': 'DHCP',
             'comment': 'Routing done', 'saved_at': '2026-11-22T08:00:00+00:00', 'size': 100, 'shared_with': [],
             'mine': False, 'shared_with_me': False},
        ]
        out = json.loads(js.run(tmp_path, runner, json.dumps({
            'saves': saves,
            'sizes': [0, 1023, 1024, 1536, 10 * 1024, 5 * 1024 * 1024, 3.5 * 1024 ** 3, 5000 * 1024 ** 3, -1, 'x', None],
            'spaces': [850, 12595, None],
            'filters': ['', 'DHCP', 'dhcp alice', 'tp lundi', 'zed routing', 'nobody', '  2b  '],
            'sorts': [{'key': 'saved_at', 'asc': True}, {'key': 'size', 'asc': False}, {'key': 'lab', 'asc': True},
                      {'key': 'owner', 'asc': True}, {'key': 'shared_with', 'asc': False}],
            'quotas': [{'max': 5, 'used': 3}, {'max': 0, 'used': 2}, None]})))
        assert out['sizes'] == ['0 B', '1023 B', '1.0 KB', '1.5 KB', '10 KB', '5.0 MB', '3.5 GB', '5000 GB', '', '', '0 B']
        assert out['spaces'] == ['850 MB', '12 GB', '']
        # the title in the language of the page (English here: no catalog), else the name of the lab
        assert out['labs'] == ['DHCP', 'sre/ospf.py', 'DHCP']
        assert out['groups'] == ['1A, TP lundi', '1A', '']
        assert out['owners'] == ['Alice Martin (alice)', 'bob', 'Carol Zed (carol)']
        assert out['split'] == {'mine': ['a'], 'shared': ['b'], 'others': ['c']}
        assert out['matches'] == [['a', 'b', 'c'], ['a', 'c'], ['a'], ['a'], ['c'], [], ['b']]
        # the newest first by default, and among equals
        assert out['defaultSort'] == ['b', 'a', 'c']
        assert out['sorts'] == [['c', 'a', 'b'], ['b', 'a', 'c'], ['a', 'c', 'b'], ['a', 'b', 'c'], ['a', 'b', 'c']]
        assert out['quotas'] == ['3 of 5 saved projects', '2 saved project(s)', '']
        assert out['nothing'] == [[], {'mine': [], 'shared': [], 'others': []}, False, True]



# the pure helpers of the shared projects (sharing_model.js)
SHARING_MODEL_RUNNER = """\
import {personName, shortName, audienceText, usersOf, connectedCount, shareLabel, shareButtonShown,
        watchSharingText, watchSharingRank, watchSharingTitle, projectKey} from './sharing_model.js';

const input = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  names: input.people.map((p) => [personName(p), shortName(p)]),
  audiences: input.audiences.map(audienceText),
  users: input.states.map((s) => usersOf(s).map((u) => [u.login, u.connected, u.owner])),
  connected: input.states.map(connectedCount),
  labels: input.states.map(shareLabel),
  shown: input.states.map((s) => [shareButtonShown(s, {isOwner: true}), shareButtonShown(s, {participant: true}),
                                  shareButtonShown(s, {})]),
  watch: input.rows.map((r) => [watchSharingText(r), watchSharingRank(r), watchSharingTitle(r)]),
  keys: input.projects.map(projectKey),
}));
"""


class TestSharedProjects:
    """The shared projects in the pages: the Share button of a project and the banner of the end
    of a sharing, the Open a shared lab button of the students, the selection bar and the Sharing
    column of the Watch page (``test_watch_page``), the modules behind them, and the pure
    helpers of sharing_model.js under the ``js`` runtime."""

    def test_project_page(self):
        # a site without the shared projects (the anonymous mode): nothing of them
        html = render('project.html', host='a01', rln=RLN, api_base=API_BASE)
        assert 'share-project' not in html and 'data-sharing="false"' in html
        html = render('project.html', host='a01', rln=RLN, api_base=API_BASE, sharing=True, saves=True)
        assert 'data-sharing="true"' in html
        # hidden until the page knows the sharing of the project (share_dialog.js), before Save and Close
        assert re.search(r'<button type="button" id="share-project" class="toggle" aria-pressed="false" hidden '
                         r'title="[^"]+">Share</button>', html)
        assert html.index('id="share-project"') < html.index('id="save-project"') < html.index('id="close-project"')
        assert '<div id="share-ended-banner" class="banner" hidden>' in html
        assert 'This project is no longer shared with you. <a href="/projects">Back to the projects</a>' in html
        # never on the page of a presentation: a spectator shares nothing and links nowhere
        shown = render('project.html', host='a01', rln=RLN, api_base=API_BASE, sharing=True,
                       presentation={'id': 'x', 'presenter': 'P'})
        assert 'share-project' not in shown and 'share-ended-banner' not in shown

    def test_open_and_projects_pages(self):
        assert 'open-shared' not in render('open.html')                        # no sharing on the site
        html = render('open.html', sharing=True)
        assert re.search(r'<button type="button" id="open-shared" title="[^"]+">Open a shared lab…</button>', html)
        assert html.index('<h1>') < html.index('id="open-shared"') < html.index('Back to the projects')
        # an instructor opens any project from the Watch page: no such button
        assert 'open-shared' not in render('open.html', sharing=True, instructor=True)
        # the cards of the projects shared with the user are drawn by projects.js, in the list of their own
        assert 'data-sharing="true"' in render('projects.html', sharing=True)

    def test_wiring(self):
        """What the modules rely on in each other and in the pages."""
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert "import {createSharing, WS_SHARE_ENDED} from './share_dialog.js';" in project
        assert "if (participant) body.classList.add('participating');" in project
        # the page of a presentation says so on every call (a participant in its audience is a spectator there)
        assert 'presentation: presentationId || undefined' in project
        assert "case 'self_evaluation':" in project and 'tabs.evaluation.pushed(ev)' in project
        assert 'if (ev.code === WS_SHARE_ENDED) {' in project and "document.addEventListener('sre-share'" in project
        assert (JS / 'share_dialog.js').read_text(encoding='utf-8').count('export const WS_SHARE_ENDED = 4413;') == 1
        from sreweb.portal.sharing import WS_SHARE_ENDED
        assert WS_SHARE_ENDED == 4413
        assert "case 4413: return _('This project is no longer shared with you.');" in \
            (JS / 'terminal.js').read_text(encoding='utf-8')
        base = (JS / 'base.js').read_text(encoding='utf-8')
        assert "if (message.t === 'share-request' || message.t === 'share') {" in base
        assert base.index("message.t === 'share-request'") < base.index("if (message.t !== 'presentation') {")
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert 'if (helper || participant) {' in terminals and 'if (!(helper || participant) || !shown) {' in terminals
        watch = (JS / 'watch.js').read_text(encoding='utf-8')
        assert "case 'sharing': return watchSharingRank(row.sharing);" in watch
        assert "event.target.closest('a, button, input, td.select, td.lab, td.group, td.sharing')" in watch
        # one definition of what a sharing reads as: no page words it by itself
        for name in ('watch.js', 'watch_sharing.js', 'share_dialog.js', 'shared_labs.js', 'projects.js'):
            assert "from './sharing_model.js'" in (JS / name).read_text(encoding='utf-8'), name
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert '--shared-bg:' in css and 'body.participating .topbar' in css and '.share-requests {' in css
        # the dialogs of the shared projects come after dialog.modal, whose width they replace
        for rule in ('dialog.share-dialog {', 'dialog.shared-labs {', 'dialog.watch-close {'):
            assert css.index('dialog.modal {') < css.index(rule), rule

    def test_model(self, tmp_path, js):
        runner = js_project(tmp_path, SHARING_MODEL_RUNNER, 'sharing_model.js', 'i18n.js')
        shared = {'available': True, 'allowed': True, 'policy': 'default', 'shared': True,
                  'owner': {'login': 'alice', 'fullname': 'Alice A', 'connected': True},
                  'participants': [{'login': 'bob', 'fullname': 'Bob B', 'connected': True},
                                   {'login': 'dave', 'fullname': '', 'connected': False}]}
        out = json.loads(js.run(tmp_path, runner, json.dumps({
            'people': [{'login': 'alice', 'fullname': 'Alice A'}, {'login': 'bob', 'fullname': ''},
                       {'login': 'carol', 'fullname': 'carol'}, None, {'login': 5}],
            'audiences': ['all', 'department:INFO1', 'custom:TP: lundi', 'INFO2', '', None,
                          {'key': 'all', 'kind': 'all', 'name': ''}, {'key': 'custom:TP A', 'kind': 'custom', 'name': 'TP A'}],
            'states': [None, {'available': True, 'allowed': False, 'shared': False},
                       {'available': False, 'allowed': True, 'shared': False}, shared,
                       {**shared, 'participants': [], 'owner': {'login': 'alice', 'fullname': '', 'connected': False}}],
            'rows': [None, {'available': False, 'allowed': True, 'policy': 'default', 'shared': False},
                     {'available': True, 'allowed': False, 'policy': 'default', 'shared': False},
                     {'available': True, 'allowed': True, 'policy': 'default', 'shared': False},
                     {'available': True, 'allowed': True, 'policy': 'allowed', 'shared': False},
                     {'available': True, 'allowed': False, 'policy': 'forbidden', 'shared': False},
                     {'available': True, 'allowed': True, 'policy': 'default', 'shared': True, 'audience': 'department:INFO1',
                      'participants': 3, 'connected': 2},
                     {'available': True, 'allowed': True, 'policy': 'allowed', 'shared': True, 'audience': 'all',
                      'participants': 0, 'connected': 0}],
            'projects': [{'host': 'a01', 'running_lab_name': 'x@@@l@@@alice'}, {'host': 'a02', 'rln': 'y@@@l@@@bob'}]})))
        assert out['names'] == [['Alice A (alice)', 'Alice A'], ['bob', 'bob'], ['carol', 'carol'], ['', ''], ['', '']]
        assert out['audiences'] == ['everybody', 'INFO1', 'TP: lundi', 'INFO2', '', '', 'everybody', 'TP A']
        assert out['users'] == [[], [], [], [['alice', True, True], ['bob', True, False], ['dave', False, False]],
                                [['alice', False, True]]]
        assert out['connected'] == [0, 0, 0, 2, 0]
        assert out['labels'] == ['Share', 'Share', 'Share', 'Shared · 2', 'Shared · 0']
        # the owner when the project can be shared at all, a participant always, an instructor while it is
        assert out['shown'] == [[False, False, False], [True, True, False], [False, True, False],
                                [True, True, True], [True, True, True]]
        texts = [row[0] for row in out['watch']]
        assert texts == ['', '', 'not allowed (default)', 'allowed (default)', 'allowed', 'forbidden',
                         'shared · 3', 'shared · 0']
        # the column sorts the shared ones first by their participants, then what may be, what may not, what cannot
        ranks = [row[1] for row in out['watch']]
        assert ranks == [-3, -2, -1, 0, 0, -1, 4, 1]
        assert out['watch'][6][2] == 'Shared with INFO1: 3 participant(s), 2 on the project now'
        assert out['watch'][1][2] == 'This project cannot be shared' and out['watch'][0][2] == ''
        assert out['watch'][2][2] == 'Its owner may not share this project'
        assert out['keys'] == ['a01\nx@@@l@@@alice', 'a02\ny@@@l@@@bob']


# the evaluation that runs, as the Evaluation tab says it (evaluation_model.js)
RUNNING_EVALUATION_RUNNER = """\
// argv: {lang, catalog: the two messages in that language ({} for English), login}
const input = JSON.parse(process.argv[2]);
globalThis.document = {documentElement: {lang: input.lang}};
globalThis.fetch = async () => ({ok: true, json: async () => input.catalog});
const {init} = await import('./i18n.js');
await init();
const {clockTime, runningFrom, runningSeconds, nextTick, runningText, selfEvalsFrom, startText} =
  await import('./evaluation_model.js');

// times of the clock of the runtime, whatever its time zone
const at = (h, m, s, ms = 0) => new Date(2026, 11, 11, h, m, s, ms).getTime();
const start = at(14, 3, 22, 250);
const alice = {login: 'alice', fullname: 'Alice A'};
const running = {since: start, by: alice};
const from = (evaluation) => {
  const kept = runningFrom(evaluation, at(14, 3, 30));
  return kept && [clockTime(new Date(kept.since)), kept.by];
};
process.stdout.write(JSON.stringify({
  clock: [clockTime(new Date(2026, 0, 2, 3, 4, 5)), clockTime(new Date(2026, 0, 2, 0, 0, 0)),
          clockTime(new Date(2026, 0, 2, 23, 59, 59))],
  seconds: [0, 999, 1000, 12749, 12750, 125000, -5000].map((ms) => runningSeconds(running, start + ms)),
  ticks: [0, 1, 999, 1000, 12600, -5000].map((ms) => nextTick(running, start + ms)),
  texts: [
    runningText(running, start, input.login),
    runningText(running, start + 12999, input.login),
    runningText({since: start, by: null}, start + 3000, input.login),
    runningText({since: start, by: {login: '', fullname: ''}}, start + 3000, input.login),
    runningText(running, start + 61000, 'bob'),
    runningText({since: start, by: {login: 'dave', fullname: ''}}, start + 2000, input.login),
  ],
  from: [from({elapsed: 8, by: alice}), from({elapsed: 0.4, by: {login: 'bob'}}), from({elapsed: 'x', by: 5}),
         from({elapsed: -3}), from({}), from(null), from(undefined), from('running'), from(7)],
  left: [{max: 3, used: 1, left: 2}, {max: 3, used: 4, left: -1}, null, undefined, 'x', {}, {max: '3', left: 1}]
    .map(selfEvalsFrom),
  button: [null, {max: 3, left: 2}].map(startText),
}));
"""


class TestRunningEvaluation:
    """The evaluation that runs on a project in the Evaluation tab of the page: the pure helpers
    of evaluation_model.js under the ``js`` runtime, in the three languages, and what the modules
    rely on in each other."""

    MESSAGES = ('Evaluation started at {time}, running for {n} s',
                'Evaluation started at {time} by {name}, running for {n} s',
                'Start evaluation', 'Start evaluation ({left} of {max} left)')

    def catalog(self, lang: str) -> dict:
        if lang == 'en':
            return {}
        import gettext
        translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
        return {msgid: translation.gettext(msgid) for msgid in self.MESSAGES}

    def run(self, tmp_path, js, lang: str) -> dict:
        runner = js_project(tmp_path, RUNNING_EVALUATION_RUNNER, 'evaluation_model.js', 'i18n.js')
        return json.loads(js.run(tmp_path, runner, json.dumps(
            {'lang': lang, 'catalog': self.catalog(lang), 'login': 'alice'})))

    def test_model(self, tmp_path, js):
        out = self.run(tmp_path, js, 'en')
        # 24 hours, two digits each: the time of the Qt GUI, never "2:03:22 PM"
        assert out['clock'] == ['03:04:05', '00:00:00', '23:59:59']
        # whole seconds, from 0; the next tick is where the count changes
        assert out['seconds'] == [0, 0, 1, 12, 12, 125, 0]
        assert out['ticks'] == [1000, 999, 1, 1000, 400, 1000]
        assert out['texts'] == [
            'Evaluation started at 14:03:22, running for 0 s',
            'Evaluation started at 14:03:22, running for 12 s',
            'Evaluation started at 14:03:22, running for 3 s',                 # the page's own click
            'Evaluation started at 14:03:22, running for 3 s',                 # nobody named
            'Evaluation started at 14:03:22 by Alice A, running for 61 s',     # somebody else's page
            'Evaluation started at 14:03:22 by dave, running for 2 s',         # no full name: the login
        ]
        # what the agent says: the seconds it has run for, counted back on the clock of the page
        alice = {'login': 'alice', 'fullname': 'Alice A'}
        assert out['from'] == [['14:03:22', alice], ['14:03:29', {'login': 'bob', 'fullname': ''}],
                               ['14:03:30', None], ['14:03:30', None], ['14:03:30', None],
                               None, None, None, None]

        # the self-evaluations of an exam; anything else is no exam
        assert out['left'] == [{'max': 3, 'left': 2}, {'max': 3, 'left': 0}, None, None, None, None, None]
        assert out['button'] == ['Start evaluation', 'Start evaluation (2 of 3 left)']

    @pytest.mark.parametrize('lang, alone, by, button', [
        ('fr', 'Évaluation lancée à 14:03:22, en cours depuis 12 s',
         'Évaluation lancée à 14:03:22 par Alice A, en cours depuis 61 s',
         ["Lancer l'évaluation", "Lancer l'évaluation (reste 2 sur 3)"]),
        ('de', 'Bewertung gestartet um 14:03:22, läuft seit 12 s',
         'Bewertung gestartet um 14:03:22 von Alice A, läuft seit 61 s',
         ['Bewertung starten', 'Bewertung starten (noch 2 von 3)']),
    ])
    def test_model_in_the_language_of_the_page(self, tmp_path, js, lang, alone, by, button):
        out = self.run(tmp_path, js, lang)
        assert out['texts'][1] == alone and out['texts'][4] == by and out['button'] == button

    @pytest.mark.parametrize('lang', ['fr', 'de'])
    def test_the_words_of_the_exam_are_those_of_the_qt_gui(self, lang):
        import gettext
        translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
        ts = (ROOT / 'translations' / f'sysreseval_{lang}.ts').read_text(encoding='utf-8')
        for msgid in ('Start evaluation ({left} of {max} left)', 'No evaluation left in this exam'):
            text = translation.gettext(msgid)
            assert text != msgid and f'<translation>{text.replace(chr(39), "&apos;")}</translation>' in ts

    def test_wiring(self):
        project = (JS / 'project.js').read_text(encoding='utf-8')
        event = project[project.index("case 'evaluation_running':"):]
        event = event[:event.index('break;')]
        # every page of the project, a spectator's and a helper's included
        assert 'applyRunningEvaluation(ev.evaluation);' in event
        assert 'spectator' not in event and 'helper' not in event
        # the project as it is fetched: the first time and after each reconnection of the events
        load = project[project.index('async function load() {'):]
        load = load[:load.index('\n}\n')]
        assert 'applyRunningEvaluation(data.evaluation);' in load
        assert load.index('applyProject(data.project);') < load.index('applyRunningEvaluation(')
        assert 'onReconnect: () => {' in project and project.count('load().catch(') >= 1
        apply = project[project.index('function applyRunningEvaluation('):]
        apply = apply[:apply.index('\n}\n')]
        assert "tab('evaluation').setRunning(evaluation || null);" in apply
        evaluation = (JS / 'tabs' / 'evaluation.js').read_text(encoding='utf-8')
        assert ("import {runningFrom, runningText, nextTick, selfEvalsFrom, startText} from "
                "'../evaluation_model.js';") in evaluation
        # hidden, as in the Qt GUI: the button is never greyed any more
        assert 'button.disabled' not in evaluation and 'button.hidden = spectator;' in evaluation
        # one definition of the message: the tab words nothing of it by itself
        assert 'Evaluation started at' not in evaluation.split("import * as api from '../api.js';")[1]
        from sreweb.agent.registry import EVENT_EVALUATION_RUNNING
        assert EVENT_EVALUATION_RUNNING == 'evaluation_running'


# ---------------------------------------------------------------------------------------------
# the keys that copy and paste in a terminal
# ---------------------------------------------------------------------------------------------

TERMINAL_KEYS_RUNNER = """\
// argv: the cases [[event, options or null], ...], the platforms
const {clipboardKey, isApple, COPY_KEYS, COPY, COPY_CLEAR, PASTE, PASTE_READ} = await import('./terminal_keys.js');
const cases = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  words: {COPY_KEYS, COPY, COPY_CLEAR, PASTE, PASTE_READ},
  results: cases.map(([ev, options]) => (options === null ? clipboardKey(ev) : clipboardKey(ev, options))),
  nothing: [clipboardKey(null), clipboardKey(undefined, {})],
  apple: JSON.parse(process.argv[3]).map((platform) => isApple(platform)),
  none: [isApple(), isApple(null), isApple(5)],
}));
"""
CLIPBOARD_SETTINGS_RUNNER = """\
// argv: what localStorage holds ('' = nothing), the values then given to set('terminal_copy_keys')
const store = {};
if (process.argv[2]) {
  store['sreweb.settings'] = process.argv[2];
}
globalThis.window = {localStorage: {getItem: (key) => (key in store ? store[key] : null),
                                    setItem: (key, value) => { store[key] = value; }}};
globalThis.document = {documentElement: {lang: 'en', style: {setProperty() {}}}};
const settings = await import('./settings.js');
const state = () => [settings.get('terminal_copy_keys'), settings.get('terminal_copy_on_select')];
const out = {loaded: state(), heard: [], after: []};
settings.onChange('terminal_copy_keys', (value) => out.heard.push(value));
settings.onChange('terminal_copy_on_select', (value) => out.heard.push(value));
for (const value of JSON.parse(process.argv[3])) {
  settings.set('terminal_copy_keys', value);
  out.after.push(state());
}
settings.set('terminal_copy_on_select', !settings.get('terminal_copy_on_select'));
out.stored = JSON.parse(store['sreweb.settings']);
process.stdout.write(JSON.stringify(out));
"""
PAGE_KEYS_RUNNER = """\
// argv: the cases [[event, options or null], ...]
const {pageClipboardKey, clipboardKey, COPY, CUT} = await import('./terminal_keys.js');
const cases = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  words: {COPY, CUT},
  results: cases.map(([ev, options]) => (options === null ? pageClipboardKey(ev) : pageClipboardKey(ev, options))),
  nothing: [pageClipboardKey(null), pageClipboardKey(undefined, {})],
}));
"""
KEY_C, KEY_V, KEY_X = 67, 86, 88


def key_event(code: int, *, shift=False, ctrl=True, alt=False, meta=False, kind='keydown', place=None) -> dict:
    """A keyboard event as a terminal gets it: *code* is its ``keyCode``, *place* its ``code``
    (the place of the key on the keyboard; the one of a US keyboard when not given)."""
    return {'type': kind, 'keyCode': code, 'code': place or f'Key{chr(code)}', 'ctrlKey': ctrl, 'shiftKey': shift,
            'altKey': alt, 'metaKey': meta}


class TestTerminalClipboardKeys:
    """What a key press does with the clipboard in a terminal of the page: the decisions of
    terminal_keys.js under the ``js`` runtime, the two settings, and what terminal.js does with
    each decision (the browser's own action for the key is cancelled, or left to the browser)."""

    SITUATIONS = [{'apple': apple, 'keys': keys, 'selection': selection, 'readonly': readonly}
                  for apple in (False, True) for keys in ('shift', 'plain')
                  for selection in (False, True) for readonly in (False, True)]

    def results(self, tmp_path, js, cases, platforms=()):
        runner = js_project(tmp_path, TERMINAL_KEYS_RUNNER, 'terminal_keys.js')
        return json.loads(js.run(tmp_path, runner, json.dumps(cases), json.dumps(list(platforms))))

    def test_the_keys_that_copy_and_paste(self, tmp_path, js):
        cases, expected = [], []

        def expect(event, situation, result):
            cases.append([event, situation])
            expected.append(result)

        for situation in self.SITUATIONS:
            apple, plain = situation['apple'], situation['keys'] == 'plain' and not situation['apple']
            selection, readonly = situation['selection'], situation['readonly']
            # Ctrl+Shift+C: always the page's, with nothing selected too (the browser would
            # open its developer tools)
            expect(key_event(KEY_C, shift=True), situation, 'copy')
            # Ctrl+Shift+V: the browser's own paste, but on a Mac, where it is no key of the browser
            expect(key_event(KEY_V, shift=True), situation,
                   None if readonly else 'paste-read' if apple else 'paste')
            # Ctrl+C: the terminal's (it interrupts) unless the user chose the plain keys and
            # text is selected; the selection of a read-only terminal is not the page's to clear
            expect(key_event(KEY_C), situation,
                   ('copy' if readonly else 'copy-clear') if plain and selection else None)
            # Ctrl+V: a key of the programs unless the user chose the plain keys
            expect(key_event(KEY_V), situation, 'paste' if plain and not readonly else None)
        out = self.results(tmp_path, js, cases)
        assert out['words'] == {'COPY_KEYS': ['shift', 'plain'], 'COPY': 'copy', 'COPY_CLEAR': 'copy-clear',
                                'PASTE': 'paste', 'PASTE_READ': 'paste-read'}
        wrong = [(case, got, want) for case, got, want in zip(cases, out['results'], expected) if got != want]
        assert not wrong and len(cases) == 64
        assert out['nothing'] == [None, None]

    def test_every_other_key_is_the_terminals(self, tmp_path, js):
        most = {'apple': False, 'keys': 'plain', 'selection': True, 'readonly': False}     # where most is taken
        events = []
        for code in (KEY_C, KEY_V):
            for shift in (False, True):
                events += [key_event(code, shift=shift, kind='keyup'), key_event(code, shift=shift, kind='keypress'),
                           key_event(code, shift=shift, alt=True),        # AltGr is Ctrl+Alt on Windows
                           key_event(code, shift=shift, meta=True),       # the browser's own on a Mac
                           key_event(code, shift=shift, ctrl=False)]      # a letter
        events += [key_event(code, shift=shift) for code in (88, 65, 45, 13) for shift in (False, True)]
        out = self.results(tmp_path, js, [[event, most] for event in events])
        assert out['results'] == [None] * len(events) and len(events) == 28

    def test_the_letter_is_the_one_the_keyboard_gives(self, tmp_path, js):
        """Not the place of the key: on a bépo keyboard C is where a US keyboard has H, and the
        place of the US C gives another letter on a Dvorak one.  xterm.js and the browser both
        go by the letter."""
        most = {'apple': False, 'keys': 'plain', 'selection': True, 'readonly': False}
        cases = [[key_event(KEY_C, shift=True, place='KeyH'), most], [key_event(74, shift=True, place='KeyC'), most],
                 [key_event(KEY_V, place='KeyU'), most], [key_event(75, place='KeyV'), most]]
        assert self.results(tmp_path, js, cases)['results'] == ['copy', None, 'paste', None]

    def test_without_options_and_with_an_unknown_setting(self, tmp_path, js):
        cases = [[key_event(KEY_C, shift=True), None], [key_event(KEY_V, shift=True), None],
                 [key_event(KEY_C), None], [key_event(KEY_V), None],
                 [key_event(KEY_C), {'keys': 'bogus', 'selection': True}], [key_event(KEY_V), {'keys': 'bogus'}],
                 [key_event(KEY_V), {'keys': 'plain'}]]
        assert self.results(tmp_path, js, cases)['results'] == ['copy', 'paste', None, None, None, None, 'paste']

    def test_a_browser_of_apple(self, tmp_path, js):
        platforms = ['MacIntel', 'Macintosh', 'MacPPC', 'iPhone', 'iPad', 'iPod', 'Linux x86_64', 'Win32',
                     'Linux armv8l', 'FreeBSD amd64', '', 'X11; Mac']
        out = self.results(tmp_path, js, [], platforms)
        assert out['apple'] == [True] * 6 + [False] * 6 and out['none'] == [False, False, False]

    @pytest.mark.parametrize('stored, loaded', [
        ('', ['shift', False]),
        ('{"terminal_copy_keys": "plain", "terminal_copy_on_select": true}', ['plain', True]),
        ('{"terminal_copy_keys": "ctrl"}', ['shift', False]),
        ('{"terminal_copy_keys": true, "terminal_copy_on_select": "yes"}', ['shift', False]),
        ('{"terminal_colors": "white_on_black"}', ['shift', False]),       # the settings of an older page
        ('not json', ['shift', False])])
    def test_the_two_settings(self, tmp_path, js, stored, loaded):
        runner = js_project(tmp_path, CLIPBOARD_SETTINGS_RUNNER, 'settings.js', 'terminal_keys.js')
        out = json.loads(js.run(tmp_path, runner, stored, json.dumps(['plain', 'bogus', 'shift', 'plain'])))
        assert out['loaded'] == loaded
        on = loaded[1]
        assert out['after'] == [['plain', on], ['shift', on], ['shift', on], ['plain', on]]
        heard = ['plain', 'shift', 'plain', not on]          # a value set again is not told again
        assert out['heard'] == (heard[1:] if loaded[0] == 'plain' else heard)
        assert out['stored']['terminal_copy_keys'] == 'plain' and out['stored']['terminal_copy_on_select'] is not on

    def test_what_the_terminal_does_with_each_decision(self):
        terminal = (JS / 'terminal.js').read_text(encoding='utf-8')
        clipboard = (JS / 'clipboard.js').read_text(encoding='utf-8')
        assert "import {clipboardKey, COPY, COPY_CLEAR, PASTE, PASTE_READ} from './terminal_keys.js';" in terminal
        # what the terminals share with the rest of the page (page_clipboard.js)
        assert ("import {APPLE, copyByCommand, lateForACopy, tellNotCopied, tellRefused} from './clipboard.js';"
                in terminal)
        assert 'export const APPLE = isApple(window.navigator.platform);' in clipboard
        # one handler of the keys, and nothing of the clipboard decided outside it
        assert terminal.count('attachCustomKeyEventHandler(') == 1
        assert 'this.term.attachCustomKeyEventHandler((ev) => this.handleClipboardKey(ev));' in terminal
        handler = terminal[terminal.index('  handleClipboardKey(ev) {'):terminal.index('  // The selection of the terminal')]
        assert ("clipboardKey(ev, {apple: APPLE, keys: this.copyKeys(), selection: this.term.hasSelection(),\n"
                "                                     readonly: this.readonly});") in handler
        copy = handler[handler.index('if (action === COPY || action === COPY_CLEAR) {'):handler.index('if (action === PASTE) {')]
        paste = handler[handler.index('if (action === PASTE) {'):handler.index('if (action === PASTE_READ) {')]
        read = handler[handler.index('if (action === PASTE_READ) {'):]
        # a copy: the browser's action cancelled first, whatever is selected (its developer
        # tools), and the key kept from xterm.js; the selection cleared for the plain Ctrl+C alone
        assert copy.index('ev.preventDefault();') < copy.index('if (this.term.hasSelection()) {')
        assert copy.index('this.copySelection().then((copied) => {') < copy.index('if (action === COPY_CLEAR) {') \
            < copy.index('this.term.clearSelection();') < copy.index('return false;')
        # a paste left to the browser: nothing cancelled, nothing read, nothing pasted by the
        # page (the paste event of the browser is the one paste)
        code = '\n'.join(line for line in paste.splitlines() if not line.strip().startswith('//'))
        assert 'return false;' in code
        assert 'preventDefault' not in code and 'readText' not in code and '.paste(' not in code
        # a paste read by the page (a Mac): the only reader of the clipboard
        assert read.index('ev.preventDefault();') < read.index('navigator.clipboard.readText().then(') \
            < read.index('return false;')
        assert terminal.count('readText(') == 1 and terminal.count('.paste(') == 1
        assert handler.rstrip().endswith('return true;\n  }')
        # the copy: the clipboard of the page, or the copy command on a field of the text; both
        # ways say whether the browser took it, and a refusal is told to the user
        assert 'return navigator.clipboard.writeText(text).then(() => true, () => false);' in terminal
        assert 'const copied = copyByCommand(text);' in terminal and 'execCommand' not in terminal
        assert clipboard.count("document.execCommand('copy')") == 1
        assert "copied = document.execCommand('copy') !== false;" in clipboard
        assert terminal.count('this.copySelection()') == 2 and terminal.count('if (!copied) {') == 2
        assert 'tellRefused();' in copy and 'toast(' not in terminal
        told = clipboard[clipboard.index('export function tellRefused() {'):]
        assert "toast(_('The browser refused to copy the selection.'), {error: true});" in told
        assert "return APPLE ? '⌘C' : _('Ctrl+Shift+C');" in clipboard

    def test_nothing_copied_by_itself_from_a_read_only_terminal(self):
        """Copy on selection is for the mouse of the user: the selection of a spectator's
        terminal is the presenter's (pointer.js), never written into the clipboard of the page."""
        terminal = (JS / 'terminal.js').read_text(encoding='utf-8')
        clipboard = (JS / 'clipboard.js').read_text(encoding='utf-8')
        start = terminal.index("this.term.attachCustomKeyEventHandler(")
        listeners = terminal[start:terminal.index('this.observer = new ResizeObserver(', start)]
        guard = listeners.index('if (!readonly) {')
        assert guard < listeners.index("this.wrap.addEventListener('mousedown', () => {")
        assert guard < listeners.index("document.addEventListener('mouseup', this.onMouseUp);")
        assert listeners.count('addEventListener(') == 2
        assert 'if (this.copyOnSelect() && this.term.hasSelection()) {' in listeners
        # too late for the browser, the write is not tried (Chrome would ask the user to let the
        # site see the clipboard): the user is told, as for a write the browser refuses
        assert '(lateForACopy() ? Promise.resolve(false) : this.copySelection()).then((copied) => {' in listeners
        assert listeners.index('if (!copied) {') < listeners.index('tellNotCopied();')
        not_copied = clipboard[clipboard.index('export function tellNotCopied() {'):
                               clipboard.index('// A copy key, or a cut key')]
        assert ("toast(format(_('Selection not copied (the mouse button was held too long for the browser): "
                "press {key}.'),") in not_copied and '{key: copyKeyName()}));' in not_copied
        late = clipboard[clipboard.index('export function lateForACopy() {'):
                         clipboard.index('// A page served without TLS')]
        assert 'const activation = window.navigator.userActivation;' in late
        assert 'return !!activation && activation.isActive === false;' in late
        assert 'onSelectionChange' not in terminal            # a selection set by the page would copy too
        close = terminal[terminal.index('  close({end = false} = {}) {'):]
        assert "document.removeEventListener('mouseup', this.onMouseUp);" in close

    def test_the_bar_of_the_terminals_tab(self):
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert "import {isApple} from '../terminal_keys.js';" in terminals
        # the settings asked at each use: a change reaches the terminals already open
        session = terminals[terminals.index('new TerminalSession('):]
        session = session[:session.index('onConnect:')]
        assert "copyKeys: () => settings.get('terminal_copy_keys')," in session
        assert "copyOnSelect: () => settings.get('terminal_copy_on_select')," in session
        assert terminals.count('new TerminalSession(') == 1
        # a select that names the keys in force, or their names alone on a Mac
        assert "const copyKeys = isApple(window.navigator.platform)" in terminals
        assert "el('option', {value: 'shift'}, _('Copy / paste: Ctrl+Shift+C / V'))," in terminals
        assert "el('option', {value: 'plain'}, _('Copy / paste: Ctrl+C / V')));" in terminals
        assert "_('Copy / paste: ⌘C / ⌘V'))" in terminals
        assert "copyKeys.addEventListener('change', () => settings.set('terminal_copy_keys', copyKeys.value));" in terminals
        assert ("copyOnSelectBox.addEventListener('change', () => settings.set('terminal_copy_on_select', "
                "copyOnSelectBox.checked));") in terminals
        assert 'copyKeys, copyOnSelect, schemeSelect, smaller, larger);' in terminals
        assert 'copyOnSelect.hidden = spectator;' in terminals


class TestPageClipboardKeys:
    """The keys of the terminals in the rest of the project page (page_clipboard.js), as the Edit
    menu of the Qt GUI has them for every view: Ctrl+Shift+C copies, Ctrl+Shift+X cuts in a text
    field, Ctrl+Shift+V is the browser's own paste; and the copy of a selection of the lab's
    text when the user chose it."""

    def results(self, tmp_path, js, cases):
        runner = js_project(tmp_path, PAGE_KEYS_RUNNER, 'terminal_keys.js')
        return json.loads(js.run(tmp_path, runner, json.dumps(cases)))

    def test_the_keys_outside_a_terminal(self, tmp_path, js):
        cases, expected = [], []
        for editable in (False, True):
            options = {'editable': editable}
            cases += [[key_event(KEY_C, shift=True), options], [key_event(KEY_X, shift=True), options],
                      [key_event(KEY_V, shift=True), options],
                      # without Shift the keys are the browser's own copy, cut and paste
                      [key_event(KEY_C), options], [key_event(KEY_X), options], [key_event(KEY_V), options]]
            # Ctrl+Shift+C always (the browser would open its developer tools), Ctrl+Shift+X
            # where there is something to cut, Ctrl+Shift+V never: the browser pastes by itself
            expected += ['copy', 'cut' if editable else None, None, None, None, None]
        out = self.results(tmp_path, js, cases)
        assert out['words'] == {'COPY': 'copy', 'CUT': 'cut'}
        assert out['results'] == expected and len(cases) == 12
        assert out['nothing'] == [None, None]

    def test_every_other_key_is_left_alone(self, tmp_path, js):
        field = {'editable': True}
        events = []
        for code in (KEY_C, KEY_X):
            events += [key_event(code, shift=True, kind='keyup'), key_event(code, shift=True, kind='keypress'),
                       key_event(code, shift=True, alt=True),        # AltGr is Ctrl+Alt on Windows
                       key_event(code, shift=True, meta=True),
                       key_event(code, shift=True, ctrl=False)]      # a capital letter typed in the field
        events += [key_event(code, shift=True) for code in (65, 70, 73, 45, 13)]      # A, F, I, Insert, Enter
        out = self.results(tmp_path, js, [[event, field] for event in events])
        assert out['results'] == [None] * len(events) and len(events) == 15

    def test_the_letter_and_the_defaults(self, tmp_path, js):
        cases = [[key_event(KEY_C, shift=True, place='KeyH'), None],      # the letter, not the place of the key
                 [key_event(74, shift=True, place='KeyC'), None],
                 [key_event(KEY_X, shift=True), None],                    # no field unless told
                 [key_event(KEY_X, shift=True, place='KeyB'), {'editable': True}]]
        assert self.results(tmp_path, js, cases)['results'] == ['copy', None, None, 'cut']

    def test_what_the_page_does_with_each_decision(self):
        page = (JS / 'page_clipboard.js').read_text(encoding='utf-8')
        assert "import {pageClipboardKey, COPY, CUT} from './terminal_keys.js';" in page
        assert "import {tellNotCopied, tellRefused, tellCutRefused} from './clipboard.js';" in page
        install = page[page.index('export function installPageClipboard('):]
        keys = install[install.index("document.addEventListener('keydown', (ev) => {"):install.index('if (spectator) {')]
        # the keys of the Display tab are the remote desktop's; a terminal handled its own keys
        # (a copy made here too would be a second one) and has nothing to cut: its cut key only
        # loses the browser's own action (Firefox switches the direction of the hidden field)
        elsewhere = "if (ev.defaultPrevented || inside(ev.target, '.display-screen')) {\n      return;\n    }\n"
        terminal = ("    if (inside(ev.target, '.xterm')) {\n"
                    "      if (pageClipboardKey(ev, {editable: true}) === CUT) {\n"
                    "        ev.preventDefault();\n      }\n      return;\n    }\n")
        code = '\n'.join(line for line in keys.split('\n') if not line.lstrip().startswith('//'))
        assert elsewhere + terminal + '    const field = textField();\n' in code
        assert code.index(terminal) < code.index('pageClipboardKey(ev, {editable: Boolean(field)') \
            < code.index("run('copy')") < code.index("run('cut')")
        assert 'return target instanceof Element && Boolean(target.closest(selector));' in page
        assert 'pageClipboardKey(ev, {editable: Boolean(field) && !field.readOnly && !field.disabled});' in keys
        # nothing but a copy or a cut is cancelled: Ctrl+Shift+V stays the browser's paste
        after = code[code.index('const field = textField();'):]
        assert after.index('if (action !== COPY && action !== CUT) {') < after.index('ev.preventDefault();')
        assert after.count('preventDefault') == 1 and code.count('preventDefault') == 2
        assert 'readText' not in page and 'clipboard.write' not in page
        # the browser's own commands, and a refusal told only when something was selected
        assert "if (!run('copy') && wanted) {" in keys and "} else if (!run('cut') && wanted) {" in keys
        assert keys.index("if (!run('copy') && wanted) {") < keys.index('tellRefused();') \
            < keys.index("} else if (!run('cut') && wanted) {") < keys.index('tellCutRefused();')
        assert 'return document.execCommand(command) !== false;' in page
        assert page.count('execCommand(') == 1

    def test_copy_on_selection_in_the_text_of_the_lab(self):
        """Not on a spectator's page (its selection may be the presenter's), not in a field (a
        text selected there to be replaced by a paste), and only when the user chose it."""
        page = (JS / 'page_clipboard.js').read_text(encoding='utf-8')
        install = page[page.index('export function installPageClipboard('):]
        guard = install.index('if (spectator) {\n    return;\n  }')
        assert guard < install.index("document.addEventListener('mousedown', (ev) => {")
        assert guard < install.index("document.addEventListener('mouseup', (ev) => {")
        assert install.count('addEventListener(') == 3
        assert 'down = ev.button === 0 && inLabText(ev.target) ? {x: ev.clientX, y: ev.clientY} : null;' in install
        assert ("return inside(target, '#panes .content') && "
                "!inside(target, 'input, textarea, select, button, label');") in page
        release = install[install.index("document.addEventListener('mouseup', (ev) => {"):]
        # a plain click selects nothing new (on selected text, the selection is still there when
        # the button is released): a drag, a double or triple click, a click with Shift do
        made = "if (!from || !(ev.detail > 1 || ev.shiftKey || ev.clientX !== from.x || ev.clientY !== from.y)) {"
        chosen = "if (!copyOnSelect() || !selection || selection.isCollapsed || selection.toString() === '') {"
        assert release.index('down = null;') < release.index(made) < release.index(chosen)
        assert release.index("if (!run('copy')) {") < release.index('tellNotCopied();')
        assert 'onSelectionChange' not in page and 'selectionchange' not in page

    def test_the_project_page_installs_it(self):
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert "import {installPageClipboard} from './page_clipboard.js';" in project
        assert project.count('installPageClipboard(') == 1
        controls = project[project.index('function setupControls() {'):]
        assert ("installPageClipboard({spectator, copyOnSelect: () => settings.get('terminal_copy_on_select')});"
                in controls)
        # the tooltip of the checkbox of the Terminals tab says where it acts
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert ("title: _('Copy the text selected with the mouse at once: in a terminal, in the course text "
                "and in the questions (never in an answer field)')},") in terminals


# ---------------------------------------------------------------------------------------------
# the theme of the pages
# ---------------------------------------------------------------------------------------------

THEME_SETTINGS_RUNNER = """\
// argv: what localStorage holds ('' = nothing), the values then given to set('terminal_colors')
const store = {};
if (process.argv[2]) {
  store['sreweb.settings'] = process.argv[2];
}
globalThis.window = {localStorage: {getItem: (key) => (key in store ? store[key] : null),
                                    setItem: (key, value) => { store[key] = value; }}};
globalThis.document = {documentElement: {lang: 'en', style: {setProperty() {}}}};
const settings = await import('./settings.js');
const state = () => [settings.get('terminal_colors'), settings.terminalScheme(false), settings.terminalScheme(true)];
const out = {loaded: state(), heard: [], after: []};
settings.onChange('terminal_colors', (value) => out.heard.push(value));
for (const value of JSON.parse(process.argv[3])) {
  settings.set('terminal_colors', value);
  out.after.push(state());
}
settings.set('word_wrap', !settings.get('word_wrap'));      // any change stores every setting
out.stored = JSON.parse(store['sreweb.settings']);
process.stdout.write(JSON.stringify(out));
"""
EVALUATION_CELLS_RUNNER = """\
// argv: the cells; a page of nothing but what el() of ui.js asks of one
class Node {}
class Element extends Node {
  constructor(tag) {
    super();
    Object.assign(this, {tag, className: '', style: {}, attributes: {}, children: []});
    this.classList = {add: (name) => { this.className = (this.className + ' ' + name).trim(); }};
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  append(...children) { this.children.push(...children); }
}
globalThis.Node = Node;
globalThis.document = {createElement: (tag) => new Element(tag), createTextNode: (text) => text,
                       documentElement: {lang: 'en'}};
const {styledCell} = await import('./evaluation_table.js');
const {roleOf, ROLE_OF_COLOR} = await import('./evaluation_rows.js');
const cells = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  table: ROLE_OF_COLOR,
  roles: cells.map(roleOf),
  drawn: cells.filter((cell) => cell).map((cell) => {
    const td = styledCell(cell, 1, false);
    return [td.className, td.style.backgroundColor || null, td.style.textAlign || null, td.children];
  }),
}));
"""
ARCHIVE_ROWS_RUNNER = """\
// argv: [elements, parts] as an archive stores them
import {buildEvaluationRows} from './evaluation_rows.js';
const [elements, parts] = JSON.parse(process.argv[2]);
const rows = buildEvaluationRows(elements, parts, {mark: 12, maximumMark: 20});
process.stdout.write(JSON.stringify(rows.map((row) => row.cells.map((cell) => [cell.color, cell.role]))));
"""


class TestTheme:
    """The theme of the pages: light (the look of before the themes), dark, or the colour scheme
    of the browser.  Two style sheets, the dark one (the dark value of every colour variable)
    applied by the ``media`` the portal writes for the theme of the browser's cookie: the page
    is drawn in its theme from the first paint, with no script and no change of the CSP."""

    SHEETS = ('<link rel="stylesheet" href="{base}/static/css/sre.css">\n'
              '<link rel="stylesheet" id="theme-dark" href="{base}/static/css/sre-dark.css" media="{media}">')

    def test_every_page_links_both_sheets(self):
        from sreweb.portal import session as S
        for theme in S.THEMES:
            for html in every_page(theme=theme, theme_media=S.THEME_MEDIA[theme]):
                assert self.SHEETS.format(base='', media=S.THEME_MEDIA[theme]) in html
                # (the project page links the sheet of xterm.js as well)
                assert html.count('/static/css/') == 2 and f' data-theme="{theme}">' in html.split('\n')[1]
        for html in every_page(base_path=BASE_PATH):
            assert self.SHEETS.format(base=BASE_PATH, media='not all') in html
        # one place names the sheets: a page with its own <head> includes it
        for name in template_names():
            text = (TEMPLATES / name).read_text(encoding='utf-8')
            assert 'sre.css' not in text and 'sre-dark.css' not in text, name
            assert ('{% include "_styles.html" %}' in text) == (name in ('base.html', 'webconf_left.html')), name
        assert S.THEME_MEDIA == {'light': 'not all', 'dark': 'all', 'system': '(prefers-color-scheme: dark)'}

    def test_the_select_of_the_top_bar(self):
        """Offered with and without a user (the sign-in page), the theme of the cookie selected;
        not on the page of a left conference, which has no top bar."""
        for page, extra in (('projects.html', {}), ('login.html', {'identity': None}),
                            ('login.html', {'identity': None, 'auth_mode': 'ldap'}),
                            ('projects.html', {'auth_mode': 'proxy'})):
            for theme in ('light', 'dark', 'system'):
                html = render(page, theme=theme, **extra)
                select = re.search(r'<select id="theme-select" title="Theme">(.*?)</select>', html, re.S)
                assert select and html.count('id="theme-select"') == 1, (page, extra)
                options = re.findall(r'<option value="(\w+)"( selected)?>([^<]+)</option>', select.group(1))
                assert options == [('light', ' selected' if theme == 'light' else '', 'Light theme'),
                                   ('dark', ' selected' if theme == 'dark' else '', 'Dark theme'),
                                   ('system', ' selected' if theme == 'system' else '', 'System theme')]
                assert html.index('class="topbar-right"') < select.start() < html.index('</header>')
        assert 'theme-select' not in render('webconf_left.html', webconf_id='r1')
        french = render('login.html', identity=None, _=__import__('sreweb.i18n', fromlist=['translator']).translator(
            'fr', [ROOT / 'locale']))
        assert 'title="Thème"' in french and '>Thème sombre</option>' in french and '>Thème du système</option>' in french

    def test_theme_js(self):
        from sreweb.portal import session as S
        theme = (JS / 'theme.js').read_text(encoding='utf-8')
        media = re.search(r'export const MEDIA = \{(.*?)\};', theme).group(1)
        assert dict(re.findall(r"(\w+): '([^']*)'", media)) == S.THEME_MEDIA
        assert re.search(r"export const THEMES = \['light', 'dark', 'system'\];", theme)
        assert list(S.THEMES) == ['light', 'dark', 'system']
        # the choice goes to the portal, the page follows without a reload, the other pages of the browser too
        assert "api.post('/api/theme', {theme: name})" in theme and 'reload' not in theme.replace('no reload', '')
        assert "document.getElementById('theme-dark')" in theme and 'link.media = MEDIA[name]' in theme
        assert 'new window.BroadcastChannel(CHANNEL)' in theme and 'channel.postMessage(name)' in theme
        assert 'window.matchMedia(' in theme and "addEventListener('change', notify)" in theme
        assert "document.cookie" not in theme and 'localStorage' not in theme       # the cookie is the portal's
        # every page loads it; what CSS cannot follow asks it
        assert "import './theme.js';" in (JS / 'base.js').read_text(encoding='utf-8')
        schema = (JS / 'tabs' / 'schema.js').read_text(encoding='utf-8')
        assert "theme: theme.isDark() ? 'dark' : undefined" in schema and 'delete q.theme;' in schema
        assert 'theme.onChange(() => {' in schema
        terminals = (JS / 'tabs' / 'terminals.js').read_text(encoding='utf-8')
        assert 'theme.onChange(applyScheme);' in terminals and "settings.onChange('terminal_colors', applyScheme);" in terminals
        assert 'settings.terminalScheme(theme.isDark())' in terminals
        assert "el('option', {value: 'theme'}, _('Same as the interface'))" in terminals

    def test_the_two_logos_of_the_empty_projects_page(self):
        """The large logo has dark blue parts, lost on a dark page: a second drawing, the one
        shown chosen by a variable of the sheets (no script)."""
        from SRE import theme_colors
        html = render('projects.html')
        assert ('<img class="logo-light" src="/static/img/sysreseval.svg" alt="SysResEval">'
                '<img class="logo-dark" src="/static/img/sysreseval-dark.svg" alt="SysResEval">') in html
        light = (STATIC / 'img' / 'sysreseval.svg').read_text(encoding='utf-8')
        dark = (STATIC / 'img' / 'sysreseval-dark.svg').read_text(encoding='utf-8')
        assert dark == theme_colors.dark_logo(light) != light
        for before, after in theme_colors.LOGO_DARK.items():
            assert before in light and before not in dark and after in dark
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert re.search(r'\.empty-logo img\.logo-light\s*\{\s*display: var\(--logo-light-display\);\s*\}', css)
        assert re.search(r'\.empty-logo img\.logo-dark\s*\{\s*display: var\(--logo-dark-display\);\s*\}', css)

    def test_the_cell_classes_of_the_evaluation_table(self):
        """The background of a cell of an evaluation is the class of its role: the sheets give
        it the colour of the theme (the colour a row carries is the one of the light theme)."""
        from SRE import evaluation_table as E, theme_colors
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        for role in E.ROLE_OF_COLOR.values():
            variable = theme_colors.COLORS['grade_' + role].css
            rule = re.search(r'table\.grid td\.ev-%s\s*\{([^{}]*)\}' % role, css)
            assert rule and f'background-color: var({variable});' in rule.group(1), role

    CELLS = [{'text': 'a', 'color': '#a8f0a8', 'align': 'left', 'role': 'ok'},        # an agent of today
             {'text': 'b', 'color': '#f0e8a8', 'align': 'center'},                    # ... of before the themes
             {'text': 'c', 'color': '#F0A8A8', 'align': 'right'},
             {'text': 'd', 'color': '#dde8f5'}, {'text': 'e', 'color': '#f0f0f0'}, {'text': '', 'color': '#000000'},
             {'text': 'g', 'color': None, 'align': 'left', 'role': None},              # no background
             {'text': 'h', 'color': '#c8e6c9'},                                        # a colour of nobody's table
             {'text': 'i', 'color': '#c8e6c9', 'role': 'zebra'},                       # the role wins
             {'text': 'j', 'color': '#a8f0a8', 'role': 'x"onclick'},                   # no role: the colour's
             {'text': 'k', 'color': None, 'role': 7}, None]

    def test_roles_of_the_cells(self, tmp_path, js):
        from SRE import evaluation_table as E
        runner = js_project(tmp_path, EVALUATION_CELLS_RUNNER, 'evaluation_table.js', 'evaluation_rows.js', 'ui.js',
                            'i18n.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps(self.CELLS)))
        assert out['table'] == E.ROLE_OF_COLOR
        assert out['roles'] == ['ok', 'meh', 'fail', 'total', 'zebra', 'separator', None, None, 'zebra', 'ok', None, None]
        assert out['drawn'] == [['ev-ok', None, None, ['a']], ['ev-meh', None, 'center', ['b']],
                                ['ev-fail', None, 'right', ['c']], ['ev-total', None, None, ['d']],
                                ['ev-zebra', None, None, ['e']], ['ev-separator', None, None, ['']],
                                ['', None, None, ['g']], ['', '#c8e6c9', None, ['h']], ['ev-zebra', None, None, ['i']],
                                ['ev-ok', None, None, ['j']], ['', None, None, ['k']]]

    def test_the_rows_of_an_archive_carry_the_roles(self, tmp_path, js):
        """The Archives page lays the table of an old evaluation out itself (evaluation_rows.js,
        the port of SRE/evaluation_table.py): its cells name their role as the agent's do."""
        from SRE import evaluation_table as E
        runner = js_project(tmp_path, ARCHIVE_ROWS_RUNNER, 'evaluation_rows.js', 'i18n.js')
        elements = [{'title': 'One', 'description': '', 'max_grade': 2, 'grade': 2, 'part': 'P'},
                    {'title': 'Two', 'description': '', 'max_grade': 2, 'grade': 1, 'part': 'P'},
                    {'title': 'Three', 'description': '', 'max_grade': 2, 'grade': 0, 'part': 'P'},
                    {'title': 'Four', 'description': '', 'max_grade': 2, 'grade': 2, 'part': 'P'},
                    {'title': 'Alone', 'description': '', 'max_grade': 1, 'grade': 1}]
        rows = json.loads(js.run(tmp_path, runner, json.dumps([elements, [{'title': 'P', 'description': 'Part'}]])))
        cells = [cell for row in rows for cell in row]
        assert len(rows) > 6 and all(role == E.ROLE_OF_COLOR.get(color) for color, role in cells)
        assert {role for _color, role in cells} == {'ok', 'meh', 'fail', 'total', 'zebra', 'separator', None}

    @pytest.mark.parametrize('stored, loaded', [
        ('', ['theme', 'black_on_white', 'white_on_black']),
        # the choice of before the themes: white on black is one, black on white was the default too
        ('{"terminal_color_scheme": "white_on_black", "word_wrap": true}', ['white_on_black'] * 3),
        ('{"terminal_color_scheme": "black_on_white", "word_wrap": true}', ['theme', 'black_on_white', 'white_on_black']),
        # the setting of today wins over what an older page left
        ('{"terminal_colors": "black_on_white", "terminal_color_scheme": "white_on_black"}', ['black_on_white'] * 3),
        ('{"terminal_colors": "theme", "terminal_color_scheme": "white_on_black"}',
         ['theme', 'black_on_white', 'white_on_black']),
        ('{"terminal_colors": "white_on_black"}', ['white_on_black'] * 3),
        ('{"terminal_colors": "pink"}', ['theme', 'black_on_white', 'white_on_black']),
        ('{"terminal_colors": 5}', ['theme', 'black_on_white', 'white_on_black']),
        ('{"terminal_color_scheme": "pink"}', ['theme', 'black_on_white', 'white_on_black']),
        ('not json', ['theme', 'black_on_white', 'white_on_black'])])
    def test_colours_of_the_terminals(self, tmp_path, js, stored, loaded):
        runner = js_project(tmp_path, THEME_SETTINGS_RUNNER, 'settings.js', 'terminal_keys.js')
        out = json.loads(js.run(tmp_path, runner, stored, json.dumps(['white_on_black', 'bogus', 'black_on_white'])))
        assert out['loaded'] == loaded
        assert out['after'] == [['white_on_black'] * 3, ['theme', 'black_on_white', 'white_on_black'],
                                ['black_on_white'] * 3]
        expected = ['white_on_black', 'theme', 'black_on_white']
        assert out['heard'] == (expected[1:] if loaded[0] == 'white_on_black' else expected)
        # what is stored: the setting of today alone
        assert out['stored']['terminal_colors'] == 'black_on_white' and 'terminal_color_scheme' not in out['stored']

    def test_a_carried_over_choice_is_stored_with_the_next_change(self, tmp_path, js):
        runner = js_project(tmp_path, THEME_SETTINGS_RUNNER, 'settings.js', 'terminal_keys.js')
        out = json.loads(js.run(tmp_path, runner, '{"terminal_color_scheme": "white_on_black"}', '[]'))
        assert out['loaded'] == ['white_on_black'] * 3 and out['heard'] == []
        assert out['stored']['terminal_colors'] == 'white_on_black' and 'terminal_color_scheme' not in out['stored']


# ---------------------------------------------------------------------------------------------
# the hints of a lab
# ---------------------------------------------------------------------------------------------

HINTS_MODEL_RUNNER = """\
// argv: {lang, catalog: the messages in that language ({} for English)}
const input = JSON.parse(process.argv[2]);
globalThis.document = {documentElement: {lang: input.lang}};
globalThis.fetch = async () => ({ok: true, json: async () => input.catalog});
const {init, resolveText} = await import('./i18n.js');
await init();
const {hintsOf, hintsOfProject, hintButtonText, hintsNote, watchHintsText, watchHintsRank, hintEntries,
       hintsElsewhere, hintsElsewhereNote, gradeWithoutHints, withoutHintsText, withoutHintsTitle,
       withoutHintsRank, evaluationHintsTaken, evaluationHintsText, listHintsTaken, summaryHints,
       summaryHintsText, summaryHintsStats} = await import('./hints_model.js');

const questions = [{hints: 2, hints_used: 1}, {hints: 1, hints_used: 0}, {}, {hints: 3, hints_used: 3}];
const taken = [
  {question: 'q1', level: 1, at: '2026-12-20T10:01:02+01:00', title: {en: 'Gateway', fr: 'Passerelle'}, levels: 2},
  {question: 'q1', level: 2, at: '2026-12-20T10:05:00+01:00', title: 'Plain', levels: 2,
   from: '20261220095000@@@sre@dhcp.py@@@alice'},                    // taken in another project of the lab
  {question: 'q2', level: 1, at: 7},                                 // an older list: no title, no count
  {question: 'q3', level: 0}, {level: '1'}, null, 'x', [],           // no entries
];
// the levels a project was given, taken in another project of its lab
const given = [{hints: 3, hints_used: 3, hints_transferred: 2}, {hints: 2, hints_used: 1, hints_transferred: 5},
               {hints: 2, hints_used: 2}, {hints: 1, hints_used: 1, hints_transferred: 0},
               {hints: 1, hints_used: 1, hints_transferred: '1'}, {hints: 1, hints_used: 1, hints_transferred: true},
               {hints: 1, hints_used: 1, hints_transferred: 0.5}, {hints_transferred: 4}, null, 'q'];
// what an evaluation tells of its grade without hints (the last evaluation of a Watch row, a row
// of the archives): a number, with the maximum and the marks beside it, or nothing
const evaluations = [
  {grade: 5.1, max_grade: 10, mark: 10.2, maximum_mark: 20, grade_without_hints: 7.5, mark_without_hints: 15},
  {max_grade: 20, grade_without_hints: 15.64},                       // no mark: no tooltip
  {grade_without_hints: 0, max_grade: 4, mark_without_hints: 0, maximum_mark: 20},     // zero is a value
  {grade_without_hints: 3, mark_without_hints: 12.5},                // neither maximum
  {grade_without_hints: 6, max_grade: 0, mark_without_hints: 20, maximum_mark: 0},
  {grade_without_hints: 2, max_grade: 4, mark_without_hints: 'A', maximum_mark: 20},   // a letter: no tooltip
  {grade: 5, max_grade: 10, mark: 10, maximum_mark: 20},             // the hints of the lab are free
  {grade_without_hints: null, mark_without_hints: 12}, {grade_without_hints: '7.5', max_grade: 10},
  {grade_without_hints: NaN}, {grade_without_hints: Infinity}, {grade_without_hints: true}, {}, null, undefined, 'x', 7,
];
const number = (value) => String(Math.round(value * 10) / 10);
// what a row of the Archives page tells of the hints its student had taken (`hints_taken`, the
// count the portal has the database make), and the lists of hints of the details of such rows
const counted = [{hints_taken: 3}, {hints_taken: 0}, {hints_taken: null}, {}, {hints_taken: '3'}, {hints_taken: -1},
                 {hints_taken: 2.5}, {hints_taken: true}, {hints_taken: NaN}, {hints_taken: Infinity}, {hints: [1, 2]},
                 null, undefined, 'x', 7, [3]];
const lists = [taken, taken.slice(0, 2), [], null, undefined, {}, 'x', 3, [null, 'x', {level: 1}]];
// the hints of an entry of a lab summary: of a row of the Watch page, or the count of an archive
const told = [{used: 2, levels: 5}, {used: 0, levels: 3}, {used: 9, levels: 3}, {levels: 3}, {used: -1, levels: 3},
              {used: 3}, {used: 0}, {used: 1, levels: 0}, {used: 1, levels: '3'}, {used: '1'}, {used: 1.5}, {used: -1},
              {}, null, undefined, 'x', 7, [1]];
process.stdout.write(JSON.stringify({
  counted: counted.map(evaluationHintsTaken),
  countedText: counted.map(evaluationHintsText),
  listed: lists.map(listHintsTaken),
  summary: told.map(summaryHints),
  summaryText: told.map(summaryHintsText),
  summaryStats: [told, [{used: 2, levels: 5}, {used: 1, levels: 5}, null, {used: 0, levels: 4}],
                 [{used: 3}, {used: 0}, null, {used: 1}], [{used: 0}], [null, undefined, {}], [], null, 'x']
    .map(summaryHintsStats),
  without: evaluations.map(gradeWithoutHints),
  withoutText: evaluations.map((evaluation) => withoutHintsText(evaluation, number)),
  withoutTitle: evaluations.map((evaluation) => withoutHintsTitle(evaluation, number)),
  withoutRank: evaluations.map(withoutHintsRank).map((rank) => (rank === -Infinity ? 'last' : rank)),
  of: [{hints: 2, hints_used: 1}, {hints: 2, hints_used: 5}, {hints: 2}, {hints: 2, hints_used: -1},
       {hints: 2, hints_used: 1.5}, {hints: '2', hints_used: 1}, {hints: 0, hints_used: 1}, {hints: true, hints_used: true},
       {hints: 2.5, hints_used: 1}, {}, null, undefined, 'q', 4].map(hintsOf),
  project: [{questions}, {questions: []}, {}, null, {questions: 'x'}, {questions: [null, 5, {hints: 1, hints_used: 1}]}]
    .map(hintsOfProject),
  button: [{levels: 2, taken: 0}, {levels: 2, taken: 1}, {levels: 2, taken: 2}, {levels: 1, taken: 0}].map(hintButtonText),
  note: [{levels: 3, taken: 0}, {levels: 3, taken: 2}].map(hintsNote),
  watch: [{used: 2, levels: 5}, {used: 0, levels: 3}, {used: 9, levels: 3}, {used: -1, levels: 3}, {levels: 3},
          {used: 1, levels: 0}, {used: 1}, null, undefined, 'x', 7, {used: 1, levels: '3'}].map(watchHintsText),
  rank: [{used: 2, levels: 5}, {used: 0, levels: 3}, {used: 9, levels: 3}, null, undefined, {used: 1, levels: 0}]
    .map(watchHintsRank),
  entries: hintEntries(taken, (text) => resolveText(text)),
  none: [hintEntries(null, String), hintEntries(undefined, String), hintEntries({}, String), hintEntries('x', String)],
  empty: hintEntries([], String),
  origins: hintEntries(['20261220095000@@@sre@dhcp.py@@@alice', '', 7, true, null, ['x'], {a: 1}]
    .map((from) => ({question: 'q', level: 1, from})), String).map((entry) => entry.elsewhere),
  elsewhere: [{questions: given}, {questions}, {questions: []}, {}, null, {questions: 'x'}].map(hintsElsewhere),
  elsewhereNote: [0, 1, 3, -1, 1.5, '2', null, undefined, true].map(hintsElsewhereNote),
}));
"""


class TestHints:
    """The hints of a lab in the pages: the pure helpers of hints_model.js under the ``js``
    runtime, the words (those of the Qt GUI), and what the modules and templates rely on."""

    MESSAGES = ('Show hint {level} of {total}', 'All hints shown', 'Hints taken: {taken} of {total}',
                'Taken in another project of this lab: {count}', 'Mark without hints: {mark} / {maximum}',
                'Mark without hints: {mark}')
    #: what the pages say of the grade an evaluation would have given without any hint
    WITHOUT_HINTS = {
        'Grade without hints': ('Points sans indices', 'Punkte ohne Hinweise'),
        'Total without hints': ('Total sans indices', 'Summe ohne Hinweise'),
        'Mark without hints: {mark} / {maximum}': ('Note sans indices : {mark} / {maximum}',
                                                   'Note ohne Hinweise: {mark} / {maximum}'),
        'Mark without hints: {mark}': ('Note sans indices : {mark}', 'Note ohne Hinweise: {mark}'),
        'What the last evaluation would have given if the student had taken no hint (a lab whose hints cost points)': None,
        'What the evaluation would have given if the student had taken no hint (a lab whose hints cost points)': None,
    }
    SHARED_WITH_THE_GUI = ('Show hint {level} of {total}', 'All hints shown', 'Hints taken: {taken} of {total}',
                           'Show hint {level} of {total}?', 'Show the hint', 'The hint could not be shown: {error}',
                           'Taken in another project of this lab: {count}')

    def run(self, tmp_path, js, lang: str) -> dict:
        import gettext
        catalog = {}
        if lang != 'en':
            translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
            catalog = {msgid: translation.gettext(msgid) for msgid in self.MESSAGES}
        runner = js_project(tmp_path, HINTS_MODEL_RUNNER, 'hints_model.js', 'i18n.js')
        return json.loads(js.run(tmp_path, runner, json.dumps({'lang': lang, 'catalog': catalog})))

    def test_model(self, tmp_path, js):
        out = self.run(tmp_path, js, 'en')
        none = {'levels': 0, 'taken': 0}
        # whole numbers above 0; never more taken than the question has
        assert out['of'] == [{'levels': 2, 'taken': 1}, {'levels': 2, 'taken': 2}, {'levels': 2, 'taken': 0},
                             {'levels': 2, 'taken': 0}, {'levels': 2, 'taken': 0}, none, none, none, none,
                             none, none, none, none, none]
        assert out['project'] == [{'levels': 6, 'taken': 4}, none, none, none, none, {'levels': 1, 'taken': 1}]
        assert out['button'] == ['Show hint 1 of 2', 'Show hint 2 of 2', 'All hints shown', 'Show hint 1 of 1']
        assert out['note'] == ['Hints taken: 0 of 3', 'Hints taken: 2 of 3']
        # the Watch page: blank for a lab without hints and for the row of an older agent, which
        # sort below every project that has hints
        assert out['watch'] == ['2 / 5', '0 / 3', '3 / 3', '0 / 3', '0 / 3', '', '', '', '', '', '', '']
        assert out['rank'] == [2, 0, 3, -1, -1, -1]
        # the hints an archive lists
        assert out['entries'] == [
            {'question': 'q1', 'title': 'Gateway', 'level': 1, 'of': '1 / 2', 'at': '2026-12-20 10:01:02+01:00',
             'elsewhere': False},
            {'question': 'q1', 'title': 'Plain', 'level': 2, 'of': '2 / 2', 'at': '2026-12-20 10:05:00+01:00',
             'elsewhere': True},
            {'question': 'q2', 'title': 'q2', 'level': 1, 'of': '1', 'at': '', 'elsewhere': False}]
        assert out['none'] == [None, None, None, None] and out['empty'] == []      # no hints / none taken
        # a hint taken in another project of the lab names it; anything else names none
        assert out['origins'] == [True, False, False, False, False, False, False]
        # how many levels a project was given: whole numbers, never more than the question has taken
        assert out['elsewhere'] == [2 + 1, 0, 0, 0, 0, 0]
        assert out['elsewhereNote'] == ['', 'Taken in another project of this lab: 1',
                                        'Taken in another project of this lab: 3', '', '', '', '', '', '']

    def test_the_grade_without_hints_of_an_evaluation(self, tmp_path, js):
        """The grade an evaluation would have given without any hint: a number the evaluation
        tells (a lab whose hints cost points), else nothing; never computed by the page."""
        out = self.run(tmp_path, js, 'en')
        nothing = [None] * 11
        assert out['without'] == [7.5, 15.64, 0, 3, 6, 2, *nothing]
        # the cell: the grade of the maximum of the evaluation; blank when it tells none
        assert out['withoutText'] == ['7.5 / 10', '15.6 / 20', '0 / 4', '3', '6 / 0', '2 / 4', *[''] * 11]
        # its tooltip: the mark, of the maximum mark when the evaluation has one; none for a letter
        assert out['withoutTitle'] == ['Mark without hints: 15 / 20', None, 'Mark without hints: 0 / 20',
                                       'Mark without hints: 12.5', 'Mark without hints: 20 / 0', None, *nothing]
        # the column sorts on the share of the maximum; an evaluation that tells none comes last
        assert out['withoutRank'] == [0.75, 0.782, 0, 3, 6, 0.5, *['last'] * 11]

    def test_the_hints_taken_of_an_evaluation(self, tmp_path, js):
        """How many levels of hints a student had taken when an archived evaluation ran: the
        count a row of the Archives page tells, a whole number from 0 (a lab with hints, none
        taken), else nothing (a lab without hints, an older portal); the same number from the
        list of the details; and what an entry of a lab summary says of its hints."""
        out = self.run(tmp_path, js, 'en')
        # a row of the table: the number as the portal gives it, never a text nor a part of one
        assert out['counted'] == [3, 0, *[None] * 14]
        assert out['countedText'] == ['3', '0', *[''] * 14]             # 0 is said, nothing is blank
        # the list of an evaluation: as many as the dialog of the evaluation lists; no list, no number
        assert out['listed'] == [3, 2, 0, None, None, None, None, None, 1]
        # an entry of a summary: of the levels of the lab when it tells them (a running project),
        # never more taken than there are; the levels taken alone otherwise (an archive)
        nothing = [None] * 9
        assert out['summary'] == [
            {'taken': 2, 'levels': 5}, {'taken': 0, 'levels': 3}, {'taken': 3, 'levels': 3}, {'taken': 0, 'levels': 3},
            {'taken': 0, 'levels': 3}, {'taken': 3, 'levels': 0}, {'taken': 0, 'levels': 0}, {'taken': 1, 'levels': 0},
            {'taken': 1, 'levels': 0}, *nothing]
        assert out['summaryText'] == ['2 / 5', '0 / 3', '3 / 3', '0 / 3', '0 / 3', '3', '0', '1', '1', *[''] * 9]
        # the statistics of the column: the most levels a project is offered when the entries tell
        # it, and the mean of the levels taken over the entries that tell their hints
        stats = out['summaryStats']
        assert stats[0]['max'] == 5 and stats[0]['average'] == pytest.approx(10 / 9)
        assert stats[1] == {'max': 5, 'average': 1}                    # the entry without hints is not counted
        assert stats[2]['max'] is None and stats[2]['average'] == pytest.approx(4 / 3)     # archives: no maximum
        assert stats[3] == {'max': None, 'average': 0}
        assert stats[4:] == [{'max': None, 'average': None}] * 4

    @pytest.mark.parametrize('lang, index', [('fr', 0), ('de', 1)])
    def test_the_grade_without_hints_in_the_language_of_the_page(self, tmp_path, js, lang, index):
        import gettext
        out = self.run(tmp_path, js, lang)
        whole, alone = (self.WITHOUT_HINTS[msgid][index] for msgid in self.MESSAGES[-2:])
        assert out['withoutTitle'][0] == whole.format(mark='15', maximum='20')
        assert out['withoutTitle'][3] == alone.format(mark='12.5')
        assert out['withoutText'][0] == '7.5 / 10'
        translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
        for msgid, texts in self.WITHOUT_HINTS.items():
            text = translation.gettext(msgid)
            assert text != msgid, msgid
            assert texts is None or text == texts[index], msgid

    @pytest.mark.parametrize('lang, button, note, title, elsewhere', [
        ('fr', ["Afficher l'indice 1 sur 2", "Afficher l'indice 2 sur 2", 'Tous les indices sont affichés',
                "Afficher l'indice 1 sur 1"], 'Indices pris : 2 sur 3', 'Passerelle',
         'Pris dans un autre projet de ce lab : 3'),
        ('de', ['Hinweis 1 von 2 anzeigen', 'Hinweis 2 von 2 anzeigen', 'Alle Hinweise angezeigt',
                'Hinweis 1 von 1 anzeigen'], 'Genutzte Hinweise: 2 von 3', 'Gateway',
         'In einem anderen Projekt dieses Labors genutzt: 3'),
    ])
    def test_model_in_the_language_of_the_page(self, tmp_path, js, lang, button, note, title, elsewhere):
        out = self.run(tmp_path, js, lang)
        assert out['button'] == button and out['note'][1] == note
        assert out['entries'][0]['title'] == title           # the title of the lab in that language, else English
        assert out['watch'][0] == '2 / 5'
        assert out['elsewhereNote'][2] == elsewhere and out['elsewhereNote'][0] == ''

    @pytest.mark.parametrize('lang', ['fr', 'de'])
    def test_the_words_are_those_of_the_qt_gui(self, lang):
        import gettext
        translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
        ts = (ROOT / 'translations' / f'sysreseval_{lang}.ts').read_text(encoding='utf-8')
        for msgid in self.SHARED_WITH_THE_GUI:
            text = translation.gettext(msgid)
            assert text != msgid and f'<translation>{text.replace(chr(39), "&apos;")}</translation>' in ts, msgid

    def test_the_class_of_a_hint_of_a_lab_is_not_one_of_the_pages(self):
        """The pages have a class ``hint`` of their own (small notes); the fragments of a lab are
        drawn under another name, which no template and no module gives to an element of the
        pages, so the rule that paints them on a dark page paints nothing else.  One module names
        it: the rules of what is kept of the text of a lab (it keeps that class there)."""
        from SRE.instructor_text import HINT_CLASS
        assert HINT_CLASS == 'lab-hint'
        pages = {path: path.read_text(encoding='utf-8') for path in (*TEMPLATES.glob('*.html'), *JS.rglob('*.js'))
                 if 'vendor' not in path.parts}
        assert any('class="hint"' in text for text in pages.values())        # the reason of the name
        assert [path.name for path, text in pages.items() if HINT_CLASS in text] == ['lab_html_model.js']
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert css.count('span.' + HINT_CLASS) == 2

    def test_the_watch_page_has_the_column_only_when_a_project_has_hints(self):
        html = render('watch.html', role='instructor')
        header = re.search(r'<th class="sortable" data-sort="hints"[^>]*>', html).group(0)
        assert header.endswith(' hidden>')
        heads = re.findall(r'data-sort="(\w+)"', html[:html.index('</thead>')])
        assert heads[heads.index('auto_eval_count') + 1] == 'hints' and heads[heads.index('hints') + 1] == 'terminals'
        watch = (JS / 'watch.js').read_text(encoding='utf-8')
        assert re.search(r"import \{watchHintsRank, watchHintsText,[^}]*\} from './hints_model.js';", watch)
        assert "const hintsHeader = table.querySelector('th[data-sort=\"hints\"]');" in watch
        # shown as soon as one row has hints; a template of before has no such header and no cell
        assert 'hintsHeader.hidden = !state.rows.some((row) => watchHintsText(row.hints));' in watch
        assert re.search(r"hintsHeader\s*\? el\('td', \{class: 'num hints', hidden: hintsHeader\.hidden,", watch)
        assert "case 'hints': return watchHintsRank(row.hints);" in watch

    def test_the_pages_have_the_grade_without_hints_only_when_an_evaluation_tells_it(self):
        """The Watch and Archives tables have a *Grade without hints* column after the mark,
        hidden in the template and shown by the page while a row has the value; the summary of
        a lab a *Total without hints* column on the same condition.  The pages of an instructor
        only: no template nor module of a student's page names it."""
        watch_html = render('watch.html', role='instructor')
        header = re.search(r'<th class="sortable" data-sort="grade_without_hints"[^>]*>([^<]*)</th>', watch_html)
        assert header.group(0).endswith(' hidden>Grade without hints</th>')
        assert 'title="What the last evaluation would have given if the student had taken no hint' in header.group(0)
        heads = re.findall(r'data-sort="(\w+)"', watch_html[:watch_html.index('</thead>')])
        at = heads.index('grade_without_hints')
        assert heads[at - 1] == 'mark' and heads[at + 1] == 'errors'
        archives_html = render('archives.html', instructor=True, archives_database=True)
        heads = re.findall(r'<th[^>]*>(.*?)</th>', archives_html[:archives_html.index('</thead>')], re.S)
        at = heads.index('Grade without hints')
        assert heads[at - 1] == 'Mark' and heads[at + 1] == 'Errors'
        header = re.search(r'<th id="archives-without-hints"[^>]*>', archives_html).group(0)
        assert header.endswith(' hidden>')
        assert 'title="What the evaluation would have given if the student had taken no hint' in header

        watch = (JS / 'watch.js').read_text(encoding='utf-8')
        assert "const withoutHintsHeader = table.querySelector('th[data-sort=\"grade_without_hints\"]');" in watch
        assert ('withoutHintsHeader.hidden = !state.rows.some((row) => gradeWithoutHints(row.last_eval) !== null);'
                in watch)
        assert re.search(r"withoutHintsHeader\s*\? el\('td', \{class: 'num without-hints', "
                         r"hidden: withoutHintsHeader\.hidden,\s*title: withoutHintsTitle\(last, formatNumber\)\},\s*"
                         r"withoutHintsText\(last, formatNumber\)\)\s*: null,", watch)
        assert "case 'grade_without_hints': return withoutHintsRank(last);" in watch
        # the cell follows the one of the mark, as its header does; the best ones first at the first click
        assert watch.index('formatNumber(last.maximum_mark)}` : \'\'),') < watch.index("class: 'num without-hints'") \
            < watch.index("el('td', {class: 'num'}, errorsText),")
        assert re.search(r"state\.sortAsc = !\[[^\]]*'mark', 'grade_without_hints',", watch)

        archives = (JS / 'archives.js').read_text(encoding='utf-8')
        assert "const withoutHintsHeader = document.getElementById('archives-without-hints');" in archives
        assert 'withoutHintsHeader.hidden = !state.rows.some((row) => gradeWithoutHints(row) !== null);' in archives
        assert re.search(r"withoutHintsHeader\s*\? el\('td', \{class: 'num without-hints', "
                         r"hidden: withoutHintsHeader\.hidden,\s*title: withoutHintsTitle\(row, formatNumber\)\},\s*"
                         r"withoutHintsText\(row, formatNumber\)\)\s*: null,", archives)
        # the summary of a lab gets the two values of each row from its details
        assert ('grade_without_hints: details.grade_without_hints, mark_without_hints: details.mark_without_hints,'
                in archives)

        summary = (JS / 'watch_summary.js').read_text(encoding='utf-8')
        assert ('const withoutHints = entries.some((entry) => gradeWithoutHints(entry.last_eval) !== null);'
                in summary)
        assert summary.count('if (withoutHints) {') == 3 and "_('Total without hints')" in summary
        assert "withoutHintsText(last, formatNumber)" in summary and "withoutHintsTitle(last, formatNumber)" in summary
        assert 'const without = totals.map(gradeWithoutHints).filter((value) => value !== null);' in summary

        # one definition of the value, in hints_model.js: no page reads the key by itself, and the
        # pages of a student (the project page and its tabs, the Projects and Open pages) not at all
        users = {path.relative_to(JS).as_posix() for path in JS.rglob('*.js') if 'vendor' not in path.parts
                 and re.search(r'[wW]ithout_?[hH]ints', path.read_text(encoding='utf-8'))}
        assert users == {'hints_model.js', 'watch.js', 'archives.js', 'watch_summary.js',
                         # the view of one user (the Users page, the instructors'): its running projects
                         # and its evaluations, through the same functions
                         'user_tabs/projects.js', 'user_tabs/evaluations.js'}
        for name in ('watch.js', 'watch_summary.js', 'user_tabs/projects.js', 'user_tabs/evaluations.js'):
            assert 'grade_without_hints' not in (JS / name).read_text(encoding='utf-8').replace(
                '"grade_without_hints"', '').replace("'grade_without_hints'", ''), name
        templates = {path.name for path in TEMPLATES.glob('*.html') if 'without hints' in path.read_text(encoding='utf-8')}
        assert templates == {'watch.html', 'archives.html'}

    #: what the header of the Hints column says on the Archives page (the levels taken when the
    #: evaluation ran) and on the Watch page (those taken now, of those the lab offers)
    HINTS_TITLES = {
        'The levels of hints the student had taken when the evaluation ran': (
            "Les niveaux d'indices que l'étudiant avait pris au moment de l'évaluation",
            'Die Hinweisstufen, die die oder der Studierende zum Zeitpunkt der Bewertung genutzt hatte'),
        'The levels of hints the student has taken, of those the lab offers': (
            "Les niveaux d'indices que l'étudiant a pris, parmi ceux que propose le projet",
            'Die Hinweisstufen, die die oder der Studierende genutzt hat, von denen, die das Labor bietet'),
    }

    def test_the_archives_page_has_the_hints_column_only_when_an_evaluation_tells_its_hints(self):
        """The Archives table has a *Hints* column between the self-evaluations and the exam
        flag, where the Watch table has its own: hidden in the template, shown by the page
        while a row tells how many levels its student had taken (a lab with hints, 0 included).
        The summary of a lab has a last column *Hints* on the same condition, on both pages:
        the levels taken when each evaluation ran (Archives), those taken now of those the lab
        offers (Watch, from the rows of its table: the agents are asked nothing more)."""
        html = render('archives.html', instructor=True, archives_database=True)
        heads = re.findall(r'<th[^>]*>(.*?)</th>', html[:html.index('</thead>')], re.S)
        at = heads.index('Hints')
        assert heads[at - 1] == 'Self-evaluations' and heads[at + 1] == 'Exam' and heads.count('Hints') == 1
        header = re.search(r'<th id="archives-hints"[^>]*>', html).group(0)
        assert header.endswith(' hidden>')
        assert 'title="The levels of hints the student had taken when the evaluation ran"' in header

        archives = (JS / 'archives.js').read_text(encoding='utf-8')
        assert "const hintsHeader = document.getElementById('archives-hints');" in archives
        # shown as soon as one row of the page tells its hints; a template of before has no such
        # header and no cell
        assert re.search(r"if \(hintsHeader\) \{\s*hintsHeader\.hidden = "
                         r"!state\.rows\.some\(\(row\) => evaluationHintsTaken\(row\) !== null\);\s*\}", archives)
        assert re.search(r"hintsHeader\s*\? el\('td', \{class: 'num hints', hidden: hintsHeader\.hidden\}, "
                         r"evaluationHintsText\(row\)\)\s*: null,", archives)
        # the cell follows the one of the self-evaluations, as its header does
        assert archives.index('String(row.auto_eval_count)),') < archives.index("class: 'num hints'") \
            < archives.index("el('td', {}, row.exam ? _('Yes') : ''));")
        # the header is set before the rows are drawn: a cell copies its `hidden`
        assert archives.index('hintsHeader.hidden = ') < archives.index('tbody.append(renderRow(row));')
        # the summary of a lab: the count of the list of each evaluation, nothing for a lab without hints
        assert 'const taken = listHintsTaken(details.hints);' in archives
        assert 'hints: taken === null ? null : {used: taken},' in archives
        assert re.search(r"renderSummaryTables\(tables, entries, \{\s*onRow: \(entry\) => detail\.open\(entry\.row\),\s*"
                         r"hintsTitle: _\('The levels of hints the student had taken when the evaluation ran'\),\s*\}\);",
                         archives)

        summary = (JS / 'watch_summary.js').read_text(encoding='utf-8')
        assert "const withHints = entries.some((entry) => summaryHintsText(entry.hints) !== '');" in summary
        assert summary.count('if (withHints) {') == 3
        assert "head1.append(el('th', {rowspan: 2, class: 'hints', title: hintsTitle}, _('Hints')));" in summary
        assert "tr.append(el('td', {class: 'num hints'}, summaryHintsText(entry.hints)));" in summary
        # after the total without hints, in the head, in each row and in the three rows of statistics
        for without, hints in (("_('Total without hints')", "_('Hints')"),
                               ("class: 'num without-hints'", "class: 'num hints'"),
                               ('totals.map(gradeWithoutHints)', 'summaryHintsStats(')):
            assert summary.index(without) < summary.index(hints), hints
        assert 'const stats = summaryHintsStats(entries.map((entry) => entry.hints));' in summary
        assert "maxRow.append(el('td', {class: 'num'}, stats.max === null ? '' : String(stats.max)));" in summary
        assert "avgRow.append(el('td', {class: 'num'}, avgText(stats.average)));" in summary
        assert 'export function renderSummaryTables(container, entries, {onRow = null, hintsTitle = null} = {}) {' in summary
        # the dialog of the Watch page: each project with the hints of its row of the table, and
        # shown again when a student takes a hint (no archive changes then)
        assert 'return entry ? {...entry, hints: watchHintsText(r.hints) ? r.hints : null} : null;' in summary
        signature = summary[summary.index('function signatureOf(rows) {'):]
        signature = signature[:signature.index('\n  }\n')]
        assert '`:${watchHintsText(r.hints)}`' in signature and 'r.last_eval.archive' in signature
        assert re.search(r"renderSummaryTables\(c\.body, entries, \{\s*hintsTitle: "
                         r"_\('The levels of hints the student has taken, of those the lab offers'\),\s*\}\);", summary)
        watch_html = render('watch.html', role='instructor')
        assert 'title="The levels of hints the student has taken, of those the lab offers"' in re.search(
            r'<th class="sortable" data-sort="hints"[^>]*>', watch_html).group(0)

        # one definition of the count, in hints_model.js: no page reads the key of a row by itself,
        # and no page of a student has it
        users = {path.relative_to(JS).as_posix() for path in JS.rglob('*.js') if 'vendor' not in path.parts
                 and 'hints_taken' in path.read_text(encoding='utf-8')}
        assert users == {'hints_model.js'}
        callers = {path.relative_to(JS).as_posix() for path in JS.rglob('*.js') if 'vendor' not in path.parts
                   and re.search(r'\b(evaluationHints\w+|listHintsTaken|summaryHints\w*)\(', path.read_text(encoding='utf-8'))}
        assert callers == {'hints_model.js', 'archives.js', 'watch_summary.js',
                           'user_tabs/overview.js', 'user_tabs/evaluations.js'}      # the Users page
        assert not [path.name for path in TEMPLATES.glob('*.html') if 'archives-hints' in path.read_text(encoding='utf-8')
                    and path.name != 'archives.html']

    @pytest.mark.parametrize('lang, index', [('fr', 0), ('de', 1)])
    def test_the_hints_column_in_the_language_of_the_page(self, lang, index):
        import gettext
        translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
        for msgid, texts in self.HINTS_TITLES.items():
            assert translation.gettext(msgid) == texts[index], msgid
        assert translation.gettext('Hints') == ('Indices', 'Hinweise')[index]

    def test_wiring(self):
        questions = (JS / 'tabs' / 'questions.js').read_text(encoding='utf-8')
        assert "import {hintsOf, hintsOfProject, hintButtonText, hintCostOf} from '../hints_model.js';" in questions
        assert "import {confirmHint} from '../hint_dialog.js';" in questions
        may = questions[questions.index('function mayTakeHints() {'):]
        may = may[:may.index('\n  }\n')]
        # the students of the project: not who watches, not an instructor helping, not after the exam
        assert 'return !spectator && !ctx.helper && !(ctx.answersReadonly && ctx.answersReadonly());' in may
        take = questions[questions.index('async function takeHint('):]
        take = take[:take.index('\n  }\n')]
        assert 'if (taking || !mayTakeHints()) {' in take
        # asked first only when the lab says what its hints cost; then one request, with the level
        assert ('if (hintsTextHtml && !(await confirmHint({level, total, html: hintsTextHtml, '
                'cost: hintCostOf(asked)}))) {') in take
        assert "await api.post(ctx.url('/hints'), {question: hash, level});" in take
        assert take.index('confirmHint(') < take.index('api.post(') and take.count('api.post(') == 1
        assert 'ctx.projectChanged(data.project);' in take
        # the button takes the level after those taken, and no other
        assert "button.addEventListener('click', () => takeHint(hash, counts.taken + 1, counts.levels));" in questions
        assert 'button.disabled = !left || taking || !mayTakeHints();' in questions
        # the bar is the first thing of the panel of the question, over its text: seen at once
        assert 'panel.prepend(hintBar);' in questions and 'panel.append(hintBar)' not in questions
        sheet = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        bar = sheet[sheet.index('.question-panel .hint-bar {'):]
        bar = bar[:bar.index('}')]
        assert 'flex: none;' in bar                                         # it does not scroll with the text
        assert 'border-bottom: 1px solid var(--border);' in bar and 'border-top' not in bar
        project = (JS / 'project.js').read_text(encoding='utf-8')
        assert re.search(r'projectChanged\(project\) \{\s*applyProject\(project\);\s*\}', project)
        evaluation = (JS / 'tabs' / 'evaluation.js').read_text(encoding='utf-8')
        show = evaluation[evaluation.index('function showHints(project) {'):]
        show = show[:show.index('\n  }\n')]
        assert 'hints.hidden = !counts.levels;' in show                    # nothing for a lab without hints
        assert 'setLabHtml(hints, project.hints_text_html);' in show and 'hints.textContent = hintsNote(counts);' in show
        # under either, the levels the student took in another project of the lab, when there are some
        assert ("import {hintsOfProject, hintsNote, hintsElsewhere, hintsElsewhereNote} from '../hints_model.js';"
                in evaluation)
        assert 'const elsewhere = hintsElsewhereNote(hintsElsewhere(project));' in show
        told = show[show.index('const elsewhere ='):]
        assert re.search(r"if \(elsewhere\) \{\s*hints\.append\(el\('p', \{class: 'hints-elsewhere'\}, elsewhere\)\);\s*\}",
                         told)
        assert show.index('hints.textContent = hintsNote(counts);') < show.index('hints.append(')
        for name in ('watch_detail.js', 'archive_detail.js'):
            assert "import {showHintsTaken} from './hints_list.js';" in (JS / name).read_text(encoding='utf-8'), name
        archive_file = (JS / 'archive_file.js').read_text(encoding='utf-8')
        assert 'return Array.isArray(view.hints) ? [...TABS.slice(0, 2), HINTS_TAB, ...TABS.slice(2)] : TABS;' in archive_file
        # the text of a lab is what lab_html.js keeps of what the agent rendered; what a list of
        # hints holds is text
        hints_list = (JS / 'hints_list.js').read_text(encoding='utf-8')
        assert 'setLabHtml' not in hints_list
        # a hint taken in another project of the lab has a mark after its time, and one line under
        # the table says what the mark means, only when a line has it (the words of the report)
        assert "const ELSEWHERE_MARK = '*';" in hints_list
        assert "el('td', {}, entry.elsewhere ? `${entry.at} ${ELSEWHERE_MARK}` : entry.at)" in hints_list
        assert 'elsewhere = elsewhere || entry.elsewhere;' in hints_list
        assert re.search(r"elsewhere\s*\? el\('p', \{class: 'muted hints-elsewhere'\}, "
                         r"`\$\{ELSEWHERE_MARK\} \$\{_\('taken in another project of this lab'\)\}`\)\s*: null\);",
                         hints_list)
        import gettext
        from SRE.command import outline
        assert outline.OTHER_PROJECT_MARK == '*'
        for lang in ('fr', 'de'):
            words = [gettext.translation(domain, localedir=str(ROOT / 'locale'), languages=[lang])
                     .gettext('taken in another project of this lab') for domain in ('sreweb', 'sre')]
            assert words[0] == words[1] != 'taken in another project of this lab', lang
        dialog = (JS / 'hint_dialog.js').read_text(encoding='utf-8')
        assert dialog.count('setLabHtml(') == 1 and 'window.confirm' not in dialog


# ---------------------------------------------------------------------------------------------
# the penalties of the hints
# ---------------------------------------------------------------------------------------------

PENALTY_ROWS_RUNNER = """\
// argv: [[elements, parts, options], ...] as the database of the archives stores them
import {buildEvaluationRows, evaluationHeader, hasHintColumns, hintPenaltyOf, hintPenaltyText}
  from './evaluation_rows.js';
const cases = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify(cases.map(([elements, parts, options]) => ({
  header: evaluationHeader(elements),
  columns: hasHintColumns(elements),
  penalties: elements.map((element) => hintPenaltyText(hintPenaltyOf(element))),
  rows: buildEvaluationRows(elements, parts, options),
}))));
"""
HINT_COST_RUNNER = """\
const {hintCostOf} = await import('./hints_model.js');
process.stdout.write(JSON.stringify([
  {hint_cost: 'Penalty with this hint: -20%'}, {hint_cost: ''}, {}, {hint_cost: 7}, {hint_cost: ['x']},
  {hint_cost: {en: 'x'}}, null, undefined, 'x', 4].map(hintCostOf)));
"""
TABLE_COLUMNS_RUNNER = """\
// argv: the numbers of columns of the tables to draw
class Node {}
class Element extends Node {
  constructor(tag) {
    super();
    Object.assign(this, {tag, className: '', style: {}, attributes: {}, children: [], classes: new Set()});
    this.classList = {
      add: (name) => this.classes.add(name),
      toggle: (name, on) => (on ? this.classes.add(name) : this.classes.delete(name)),
    };
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  set textContent(value) { this.children = [value]; }
}
globalThis.Node = Node;
globalThis.document = {createElement: (tag) => new Element(tag), createTextNode: (text) => text,
                       documentElement: {lang: 'en'}};
const {renderEvaluationTable, MANY_COLUMNS} = await import('./evaluation_table.js');
const table = new Element('table');
const seen = [];
for (const columns of JSON.parse(process.argv[2])) {
  const header = Array.from({length: columns}, (unused, i) => `h${i}`);
  renderEvaluationTable(table, header, [{kind: 'element', bold: false, span: false,
                                         cells: header.map((text) => ({text, color: null, align: 'left'}))}]);
  seen.push(table.classes.has('many-columns'));
}
process.stdout.write(JSON.stringify({seen, limit: MANY_COLUMNS}));
"""


class TestHintPenalties:
    """The penalties of the hints in the pages (``SRE.hint_penalties``): the table the Archives
    page lays out itself from the stored elements is, cell for cell, the one Python builds for
    the same evaluation; the cost of a hint is a text of the agent, shown as text."""

    @staticmethod
    def stored(kind, value, removed):
        return {'kind': kind, 'value': value, 'points': removed}

    def elements(self) -> list:
        """The elements of an evaluation as the database of the archives stores them."""
        s = self.stored
        return [
            {'title': 'a', 'description': {'en': 'Gateway', 'fr': 'Passerelle'}, 'grade': 4, 'max_grade': 4,
             'part': 'p1', 'scope': 3, 'bonus': False,
             'hint_penalty': {'self': s('percent', 20, 0.8), 'exo': s('percent', 35, 1.4)}},
            {'title': 'b', 'description': '', 'grade': 1.5, 'max_grade': 2, 'part': 'p1', 'scope': 3, 'bonus': False,
             'hint_penalty': {'self': s('points', 1, 1), 'exo': s('points', 1, 1)}},
            {'title': 'c', 'description': 'No rule', 'grade': 2, 'max_grade': 2, 'part': 'p1', 'scope': 3},
            {'title': 'd', 'description': 'All lost', 'grade': 0.5, 'max_grade': 2, 'part': 'p2', 'scope': 2,
             'hint_penalty': {'exo': s('points', 2, 0.5)}},
            {'title': 'e', 'description': 'Nothing earned', 'grade': 0, 'max_grade': 2, 'part': 'p2', 'scope': 3,
             'hint_penalty': {'exo': s('percent', 50, 0)}},
            {'title': 'f', 'description': 'A penalty element', 'grade': -1, 'max_grade': 0, 'part': None, 'scope': 3},
            {'title': 'g', 'description': 'Extra', 'grade': 1, 'max_grade': 1, 'part': None, 'scope': 3, 'bonus': True,
             'hint_penalty': {'self': s('percent', 0, 0), 'exo': s('percent', 0, 0)}},
            {'title': 'h', 'description': 'Own', 'grade': 3, 'max_grade': 3, 'part': None, 'scope': 1,
             'hint_penalty': {'self': s('percent', 20, 0.6)}},
            {'title': 'i', 'description': 'Third of a point', 'grade': 1, 'max_grade': 1, 'part': None, 'scope': 3,
             'hint_penalty': {'exo': s('percent', 33, 0.33)}},
        ]

    PARTS = [{'title': 'p1', 'description': {'en': 'Part one'}}, {'title': 'p2', 'description': ''},
             {'title': 'empty', 'description': 'Nothing in it'}]

    def cases(self) -> list:
        elements, s = self.elements(), self.stored
        plain = [{k: v for k, v in e.items() if k != 'hint_penalty'} for e in elements]
        self_only = [dict(e, hint_penalty={'self': s('percent', 20, 0.8)}) for e in plain]
        unreadable = [dict(e, hint_penalty=p) for e, p in zip(plain, (
            'x', 7, [], {}, {'exo': 'x'}, {'exo': s('other', 1, 1)}, {'exo': {'kind': 'percent', 'value': '35', 'points': 1}},
            {'exo': {'kind': 'percent', 'value': 35}}, {'exo': s('percent', -1, 1)}))]
        letters = [dict(e, grade=None, max_grade=None, grade_letter=letter)
                   for e, letter in zip(elements, ('OK', 'MEH', 'FAIL', 'OK', 'OK', 'OK', 'OK', 'OK', 'OK'))]
        untouched = [dict(e, hint_penalty={'exo': s('percent', 0, 0)}) for e in plain]
        tenths = [dict(plain[0], title=str(n), grade=1.5, hint_penalty={'exo': s('points', 0.1, 0.1)}) for n in range(3)]
        mark = {'mark': 12.5, 'maximumMark': 20.5}
        # a letter that still holds a number; a part none of whose elements has a grade; an element
        # of the self-evaluations alone that holds a penalty of the others all the same
        lettered = [dict(e, grade_letter='MEH') for e in elements]
        no_number = [elements[0], dict(elements[3], grade=None), dict(elements[4], grade=None)]
        misplaced = [dict(elements[7], hint_penalty={'exo': s('percent', 20, 0.6)})]
        return [
            [elements, self.PARTS, mark], [elements, self.PARTS, {}], [elements, [], mark],
            [plain, self.PARTS, mark], [self_only, self.PARTS, mark], [unreadable, self.PARTS, mark],
            [letters, self.PARTS, mark], [untouched, self.PARTS, mark], [tenths, [], {}],
            [[elements[0]], [], mark], [[], [], mark], [[elements[7]], [], {}],
            [lettered, self.PARTS, mark], [no_number, self.PARTS, mark], [misplaced, [], mark],
        ]

    def python_rows(self, elements, parts, options) -> dict:
        from SRE import evaluation_table as E
        grades = [dict({k: v for k, v in e.items() if k != 'part'}, grade_part=e.get('part')) for e in elements
                  if e.get('scope', 3) & params.EXO_EVAL_SCOPE]
        with_hints = E.hint_columns(grades, scope=params.EXO_EVAL_SCOPE)
        return {'header': E.header_labels(debug=False, translate=lambda text: text, hint_columns=with_hints),
                'columns': with_hints,
                'rows': E.rows_to_json(E.build_evaluation_rows(
                    grades, parts, mark=options.get('mark'), maximum_mark=options.get('maximumMark'),
                    lang_priority=['en'], translate=lambda text: text, scope=params.EXO_EVAL_SCOPE))}

    def test_the_table_of_the_archives_page_is_the_one_of_python(self, tmp_path, js):
        runner = js_project(tmp_path, PENALTY_ROWS_RUNNER, 'evaluation_rows.js', 'i18n.js')
        cases = self.cases()
        out = json.loads(js.run(tmp_path, runner, json.dumps(cases)))
        assert len(out) == len(cases) == 15
        for number, (got, case) in enumerate(zip(out, cases)):
            expected = self.python_rows(*case)
            assert got['header'] == expected['header'], number
            assert got['columns'] is expected['columns'], number
            assert got['rows'] == expected['rows'], number
        # and what these tables are: the columns only for a rule of the instructor's evaluations
        assert [got['columns'] for got in out] == [True, True, True, False, False, False, True, True, True, True,
                                                   False, False, True, True, False]
        assert out[0]['header'] == ['Element', 'Grade', 'Hints', 'Final grade', 'Max grade']
        assert out[3]['header'] == ['Element', 'Grade', 'Max grade']

    def test_the_rows_of_an_evaluation_with_penalties(self, tmp_path, js):
        """The same table read as texts, so that a mistake made on both sides is seen."""
        runner = js_project(tmp_path, PENALTY_ROWS_RUNNER, 'evaluation_rows.js', 'i18n.js')
        (out,) = json.loads(js.run(tmp_path, runner, json.dumps(self.cases()[:1])))
        assert [[c['text'] for c in row['cells']] for row in out['rows']] == [
            ['Part one'],
            ['Gateway', '4', '-35%', '2.6', '4'],
            ['b', '1.5', '-1', '0.5', '2'],
            ['No rule', '2', '', '2', '2'],
            ['Total for Part one', '7.5', '-2.4', '5.1', '8'],
            [''],
            ['p2'],
            ['All lost', '0.5', '-2', '0', '2'],
            ['Nothing earned', '0', '-50%', '0', '2'],
            ['Total for p2', '0.5', '-0.5', '0', '4'],
            [''],
            ['A penalty element', '-1', '', '-1', '0'],
            ['Extra', '1', '', '1', '1 (Bonus)'],
            ['Third of a point', '1', '-33%', '0.67', '1'],
            ['Total', '9', '-3.23', '5.77', '13'],
            ['Mark', '', '', '12.5 / 20.5', ''],
        ]
        assert out['penalties'] == ['-35%', '-1', '', '-2', '-50%', '', '', '', '-33%']
        roles = [[c['role'] for c in row['cells']] for row in out['rows']]
        assert roles[1] == [None, 'ok', None, 'meh', None]                  # the full grade, less 35 %
        assert roles[7] == [None, 'meh', None, 'fail', None]                # everything lost

    def test_the_cost_of_a_hint_is_a_text_of_the_agent(self, tmp_path, js):
        runner = js_project(tmp_path, HINT_COST_RUNNER, 'hints_model.js', 'i18n.js')
        assert json.loads(js.run(tmp_path, runner)) == ['Penalty with this hint: -20%', '', '', '', '', '', '', '',
                                                         '', '']

    def test_the_cost_beside_the_button_and_in_the_question_asked(self):
        questions = (JS / 'tabs' / 'questions.js').read_text(encoding='utf-8')
        bar = questions[questions.index('function drawHintBar('):]
        assert "const cost = hintCostOf(question);" in bar
        assert ("hintBar = el('div', {class: 'hint-bar'}, button, el('span', {class: 'hint-cost', hidden: !cost}, cost),"
                in bar)
        # a cost alone asks no question: only a lab that says something of its hints does
        assert 'if (hintsTextHtml && !(await confirmHint(' in bar and 'if (cost' not in bar
        dialog = (JS / 'hint_dialog.js').read_text(encoding='utf-8')
        assert 'export function confirmHint({level, total, html, cost}) {' in dialog
        assert "text.append(el('p', {class: 'hint-cost'}, cost));" in dialog
        # the cost is text: the one markup of the dialog is the text of the lab
        assert dialog.count('setLabHtml(') == 1 and 'setLabHtml(text, html);' in dialog
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert '.question-panel .hint-bar .hint-cost { font-size: 12px; color: var(--muted); }' in css

    def test_a_table_of_many_columns_has_narrower_number_columns(self, tmp_path, js):
        """The nine columns of a debug project whose hints cost points."""
        runner = js_project(tmp_path, TABLE_COLUMNS_RUNNER, 'evaluation_table.js', 'evaluation_rows.js', 'ui.js',
                            'i18n.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps([3, 5, 6, 7, 9, 5, 3])))
        assert out == {'seen': [False, False, False, True, True, False, False], 'limit': 6}
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert 'table.grid.evaluation.many-columns td.num { width: 62px; white-space: nowrap; }' in css
        assert 'table.grid.evaluation.many-columns th { white-space: normal; }' in css

    def test_the_archives_dialog_gives_the_header_its_elements(self):
        detail = (JS / 'archive_detail.js').read_text(encoding='utf-8')
        assert "import {buildEvaluationRows, evaluationHeader} from './evaluation_rows.js';" in detail
        assert 'renderEvaluationTable(c.table, evaluationHeader(details.elements || []), rows);' in detail

    @pytest.mark.parametrize('lang', ['fr', 'de'])
    def test_the_words_of_the_columns_and_of_the_cost_are_translated(self, lang):
        import gettext
        from SRE import evaluation_table as E, hint_penalties
        translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
        columns = ('Hints', 'Final grade', 'self Hints', 'self Final', 'exo Hints', 'exo Final')
        assert set(columns) <= set(E.TEXTS) and len(hint_penalties.TEXTS) == 11
        for text in (*columns, *hint_penalties.TEXTS):
            assert translation.gettext(text) != text, text


# ---------------------------------------------------------------------------------------------
# the parameters the script of a lab adjusted when a project started, in the dialogs of an evaluation
# ---------------------------------------------------------------------------------------------

ADJUSTED_MODEL_RUNNER = """\
// argv: the records to read
const {adjustedValue, adjustedEntries, adjustedScript} = await import('./adjusted_model.js');
const records = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  values: [true, false, 0, 1, 2.5, 'a b', '', ['20%', '30%'], [], {self: [1], exo: [2]}, null, undefined,
           () => 1].map(adjustedValue),
  entries: records.map(adjustedEntries),
  scripts: records.map(adjustedScript),
  nothing: [adjustedEntries(undefined), adjustedScript(undefined)],
}));
"""
ADJUSTED_ELEMENT_RUNNER = """\
// argv: {lang, catalog, records}: what the dialogs show for each record
class Node {}
class Element extends Node {
  constructor(tag) {
    super();
    Object.assign(this, {tag, className: '', attributes: {}, children: [], hidden: false});
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  append(...children) { this.children.push(...children); }
  set textContent(value) { this.children = value === '' ? [] : [value]; }
}
const input = JSON.parse(process.argv[2]);
globalThis.Node = Node;
globalThis.document = {createElement: (tag) => new Element(tag), createTextNode: (text) => text,
                       documentElement: {lang: input.lang}};
globalThis.fetch = async () => ({ok: true, json: async () => input.catalog});
const {init} = await import('./i18n.js');
await init();
const {adjustedParameters, showAdjustedParameters} = await import('./adjusted_parameters.js');
// an element as [tag, class, child, ...], a text as itself
const tree = (node) => (node instanceof Element
  ? [node.tag, node.className, ...node.children.map(tree)] : node);
const shown = [];
const container = new Element('div');
container.append('what the dialog showed before');
for (const record of input.records) {
  showAdjustedParameters(container, record);
  shown.push({hidden: container.hidden, children: container.children.map(tree)});
}
const built = adjustedParameters(input.records[0]);
process.stdout.write(JSON.stringify({
  built: built === null ? null : tree(built),
  none: input.records.map((record) => adjustedParameters(record) === null),
  shown,
}));
"""


class TestAdjustedParameters:
    """What the script of a lab adjusted when a project started, in the dialogs of an evaluation
    (the Watch page, the Archives page): the pure reader of the record under the ``js`` runtime,
    the element the dialogs show, the words, and what the modules rely on."""

    RECORD = {'attributes': {'no_mark_on_self_grade': False, 'hint_penalties': ['20%', '30%'], 'max_hint_level': 1,
                             'hint_transfer_period': '4h', 'Zeta': 0},
              'flavor': {'size': 'large'}, 'script': '/opt/sre/lab/course/adjust.py'}
    ENTRIES = [{'name': 'Zeta', 'value': '0'}, {'name': 'hint_penalties', 'value': '["20%","30%"]'},
               {'name': 'hint_transfer_period', 'value': '"4h"'}, {'name': 'max_hint_level', 'value': '1'},
               {'name': 'no_mark_on_self_grade', 'value': 'false'}, {'name': 'flavor', 'value': '{"size":"large"}'}]
    #: (a record, its entries, its script)
    RECORDS = [
        (RECORD, ENTRIES, '/opt/sre/lab/course/adjust.py'),
        # a flavor alone, a name; attributes alone; no script named
        ({'flavor': 'medium', 'script': 'x.py'}, [{'name': 'flavor', 'value': '"medium"'}], 'x.py'),
        ({'attributes': {'no_hints': True}}, [{'name': 'no_hints', 'value': 'true'}], ''),
        # a record that adjusts nothing
        ({}, [], ''), ({'attributes': {}, 'script': 's.py'}, [], 's.py'), ({'attributes': {}, 'flavor': None}, [], ''),
        # what is no table of attributes is none; a script that is no name is none
        ({'attributes': ['no_hints'], 'flavor': 0, 'script': 7}, [{'name': 'flavor', 'value': '0'}], ''),
        ({'attributes': 'no_hints', 'script': ['a']}, [], ''),
        ({'attributes': None, 'flavor': False, 'script': None}, [{'name': 'flavor', 'value': 'false'}], ''),
        # no record: a project whose lab names no script, an archive of before, anything else
        (None, None, ''), ('broken', None, ''), (['attributes'], None, ''), (7, None, ''), (True, None, ''),
    ]
    MESSAGES = ('Parameters adjusted at the start of the project', 'Parameter', 'Value', 'Script: {script}')
    WORDS = {
        'fr': ('Paramètres ajustés au démarrage du projet', 'Paramètre', 'Valeur', 'Script : {script}'),
        'de': ('Beim Start des Projekts angepasste Parameter', 'Parameter', 'Wert', 'Skript: {script}'),
    }

    def test_model(self, tmp_path, js):
        runner = js_project(tmp_path, ADJUSTED_MODEL_RUNNER, 'adjusted_model.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps([record for record, _, _ in self.RECORDS])))
        # a value is shown as its JSON text; what has none (undefined, a function) as nothing
        assert out['values'] == ['true', 'false', '0', '1', '2.5', '"a b"', '""', '["20%","30%"]', '[]',
                                 '{"self":[1],"exo":[2]}', 'null', '', '']
        # the attributes in the order of their names (capitals first, as a sort of the names), the flavor last
        assert out['entries'] == [entries for _, entries, _ in self.RECORDS]
        assert out['scripts'] == [script for _, _, script in self.RECORDS]
        assert out['nothing'] == [None, '']

    def test_the_model_is_pure(self):
        """No page, no translation, no request: what a test runs alone, and what cannot leak."""
        model = (JS / 'adjusted_model.js').read_text(encoding='utf-8')
        assert 'import ' not in model and 'document' not in model and 'fetch' not in model
        assert re.findall(r'^export function (\w+)', model, re.M) == ['adjustedValue', 'adjustedEntries',
                                                                      'adjustedScript']

    def element(self, tmp_path, js, lang: str, records) -> dict:
        import gettext
        catalog = {}
        if lang != 'en':
            translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
            catalog = {msgid: translation.gettext(msgid) for msgid in self.MESSAGES}
        runner = js_project(tmp_path, ADJUSTED_ELEMENT_RUNNER, 'adjusted_model.js', 'adjusted_parameters.js',
                            'ui.js', 'i18n.js')
        return json.loads(js.run(tmp_path, runner, json.dumps({'lang': lang, 'catalog': catalog, 'records': records})))

    @pytest.mark.parametrize('lang', ['en', 'fr', 'de'])
    def test_the_element_of_the_dialogs(self, tmp_path, js, lang):
        heading, parameter, value, script = self.WORDS.get(lang, self.MESSAGES)
        out = self.element(tmp_path, js, lang, [self.RECORD])
        assert out['built'] == [
            'div', 'adjusted-parameters',
            ['h3', '', heading],
            ['table', 'grid',
             ['thead', '', ['tr', '', ['th', '', parameter], ['th', '', value]]],
             ['tbody', '', *[['tr', '', ['td', '', entry['name']], ['td', '', entry['value']]]
                             for entry in self.ENTRIES]]],
            ['p', 'muted adjusted-script', script.replace('{script}', '/opt/sre/lab/course/adjust.py')]]
        assert out['shown'] == [{'hidden': False, 'children': [out['built']]}]

    def test_nothing_is_shown_without_a_record_or_for_one_that_adjusts_nothing(self, tmp_path, js):
        records = [record for record, _, _ in self.RECORDS]
        out = self.element(tmp_path, js, 'en', records)
        expected = [not entries for _, entries, _ in self.RECORDS]
        assert out['none'] == expected and expected.count(True) == 9
        # the container is emptied each time: nothing of the evaluation shown before stays
        for record, shown, nothing in zip(records, out['shown'], expected):
            assert shown['hidden'] is nothing, record
            assert len(shown['children']) == (0 if nothing else 1), record
        # no script named: no line under the table
        (without,) = [shown['children'][0] for (record, _, _), shown in zip(self.RECORDS, out['shown'])
                      if record == {'attributes': {'no_hints': True}}]
        assert [child[0] for child in without[2:]] == ['h3', 'table']

    def test_what_a_record_holds_is_shown_as_text(self):
        """A value and the path of a script come from a file of a pool host: text nodes, never
        markup."""
        module = (JS / 'adjusted_parameters.js').read_text(encoding='utf-8')
        assert 'innerHTML' not in module and 'setLabHtml' not in module and 'insertAdjacent' not in module
        assert "import {el} from './ui.js';" in module
        assert "import {adjustedEntries, adjustedScript} from './adjusted_model.js';" in module
        assert "el('tr', {}, el('td', {}, entry.name), el('td', {}, entry.value))" in module
        assert "format(_('Script: {script}'), {script})" in module

    @pytest.mark.parametrize('name, key, source', [
        ('watch_detail.js', 'data.adjusted_parameters', "await api.get(`${projectApi(c.row)}/evaluation`)"),
        ('archive_detail.js', 'details.adjusted_parameters',
         "await api.get(`/api/archives/${encodeURIComponent(c.row.id)}`)"),
    ])
    def test_wiring(self, name, key, source):
        """Both dialogs: a place of its own after the hints taken, filled from the answer an
        instructor alone gets, and emptied when that answer does not come."""
        dialog = (JS / name).read_text(encoding='utf-8')
        assert "import {showAdjustedParameters} from './adjusted_parameters.js';" in dialog
        assert "const adjusted = el('div', {class: 'evaluation-adjusted', hidden: true});" in dialog
        assert re.search(r"caption, table, errors, hints, adjusted,\n\s+el\('div', \{class: 'buttons'\}", dialog)
        assert source in dialog
        load = dialog[dialog.index('async function load()'):]
        failed = load[load.index('} catch (e) {'):load.index('if (c !== current) {\n      return;\n    }\n    c.')]
        assert 'showHintsTaken(c.hints, null);\n      showAdjustedParameters(c.adjusted, null);' in failed
        assert dialog.count('showAdjustedParameters(') == 2
        assert f'showAdjustedParameters(c.adjusted, {key});' in load
        assert load.index('showHintsTaken(c.hints, d') < load.index(f'showAdjustedParameters(c.adjusted, {key});')

    def test_no_other_page_reads_the_record(self):
        """The record is in what an instructor is answered about an evaluation: the two dialogs
        show it, and no module of a page a student opens names it."""
        users = {path.relative_to(JS).as_posix() for path in JS.rglob('*.js')
                 if 'vendor' not in path.parts and 'adjusted' in path.read_text(encoding='utf-8')}
        assert users == {'adjusted_model.js', 'adjusted_parameters.js', 'watch_detail.js', 'archive_detail.js'}
        templates = {path.name for path in (ROOT / 'web' / 'templates').glob('*.html')
                     if 'adjusted' in path.read_text(encoding='utf-8')}
        assert templates == set()

    def test_css(self):
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        # the table has the edges of the evaluation table above it, as the one of the hints taken
        assert '.adjusted-parameters table.grid { width: 100%; margin: 0 0 8px; }' in css
        assert '.hints-taken table.grid { width: 100%; margin: 0 0 8px; }' in css
        assert '.adjusted-parameters h3 { margin: 10px 0 4px; font-size: 1em; }' in css
        # a value and a path are long words: they wrap where they must
        assert '.adjusted-parameters table.grid td { font-family: var(--mono); overflow-wrap: anywhere; }' in css
        assert '.adjusted-parameters .adjusted-script { margin: 0 0 8px; font-size: 12px; overflow-wrap: anywhere; }' in css
        assert re.search(r'^\s*--mono:', css, re.M)

    @pytest.mark.parametrize('lang', ['fr', 'de'])
    def test_the_words_are_translated(self, lang):
        import gettext
        translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
        assert tuple(translation.gettext(text) for text in self.MESSAGES) == self.WORDS[lang]
        # each of them is asked for by the module, as written
        module = (JS / 'adjusted_parameters.js').read_text(encoding='utf-8')
        for text in self.MESSAGES:
            assert f"_('{text}')" in module, text


# ---------------------------------------------------------------------------------------------
# the markup a pool host wrote: the texts of a lab and the drawing of its schema
# ---------------------------------------------------------------------------------------------

LAB_HTML_RUNNER = """\
// argv: {name of a function of lab_html_model.js: [[its arguments], ...]}
const model = await import('./lab_html_model.js');
const cases = JSON.parse(process.argv[2]);
const results = {};
for (const [name, calls] of Object.entries(cases)) {
  results[name] = calls.map((args) => model[name](...args));
}
process.stdout.write(JSON.stringify({prefix: model.ID_PREFIX, results}));
"""
#: What a page may do with markup: every way of turning text into nodes, or of taking nodes of
#: another document.  One module holds them (lab_html.js), in a document that runs nothing.
MARKUP_SINKS = ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'DOMParser', 'importNode', 'adoptNode',
                'document.write', 'createContextualFragment', 'srcdoc', 'setHTMLUnsafe', 'parseHTMLUnsafe',
                'createHTMLDocument', 'setHTML(', 'XMLSerializer', 'eval(', 'new Function')
#: The modules that show a text or the drawing a host sent: each through lab_html.js.
LAB_HTML_USERS = {'form.js', 'hint_dialog.js', 'open.js', 'svgpanzoom.js', 'evaluation.js', 'informations.js',
                  'questions.js'}
PNG = 'data:image/png;base64,iVBORw0KGgo='
SVG_ICON = 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4='


class TestLabHtmlModel:
    """lab_html_model.js: what is kept of the markup of a pool host, element by element and
    attribute by attribute (the rules have no DOM: run under the JavaScript runtime)."""

    def results(self, tmp_path, js, cases):
        runner = js_project(tmp_path, LAB_HTML_RUNNER)
        out = json.loads(js.run(tmp_path, runner, json.dumps(cases)))
        assert out['prefix'] == 'labtext-'
        return out['results']

    @staticmethod
    def check(results, name, table):
        """*table*: [(arguments, expected)]; None = not kept."""
        got = results[name]
        assert len(got) == len(table)
        wrong = [(args, value, expected) for (args, expected), value in zip(table, got) if value != expected]
        assert wrong == [], name

    def test_ids_and_links(self, tmp_path, js):
        ids = [(['sec.2'], 'labtext-sec.2'), (['a_b-c'], 'labtext-a_b-c'), (['x' * 64], 'labtext-' + 'x' * 64),
               (['x' * 65], None), ([''], None), (['a b'], None), (['é'], None), (['a"b'], None), (['a<b'], None),
               ([3], None), ([None], None), ([['x']], None)]
        good = ['https://example.org', 'http://example.org:8080/a?b=c#d', 'HTTPS://Example.ORG/x',
                'https://[2001:db8::1]/x', 'https://example.org.', 'http://127.0.0.1:8080/',
                'https://example.org/a%20b?q=%C3%A9', 'https://example.org?x', 'https://example.org#x']
        bad = ['javascript:alert(1)', ' javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'java\tscript:alert(1)',
               'data:text/html,<script>alert(1)</script>', 'vbscript:x', 'blob:https://example.org/1',
               'file:///etc/passwd', 'ftp://example.org/', 'mailto:someone@example.org', 'tel:112',
               # an address of the site itself, or one the address of the page completes
               '/projects', 'projects', '//elsewhere.example/x', '?lang=fr', '', '.',
               'https://', 'https:///x', 'https:example.org', 'https://exa mple.org', 'https://example.org/a b',
               'https://example.org/x\n', '\nhttps://example.org/', 'https://example.org:999999/',
               # who is asked is not who it looks like
               'https://good.example@elsewhere.example/', 'https://good.example\\@elsewhere.example/',
               'https://good.example:pass@elsewhere.example/']
        links = ([(['#tag'], '#labtext-tag'), (['#sec.2'], '#labtext-sec.2'), (['#'], None), (['#a b'], None),
                  (['#' + 'x' * 65], None), ([None], None), ([7], None)]
                 + [([value], value) for value in good] + [([value], None) for value in bad])
        results = self.results(tmp_path, js, {'cleanId': [args for args, _ in ids],
                                              'cleanHref': [args for args, _ in links]})
        self.check(results, 'cleanId', ids)
        self.check(results, 'cleanHref', links)

    def test_classes_and_styles(self, tmp_path, js):
        from SRE.instructor_text import HINT_CLASS
        classes = [(['instructor'], 'instructor'), ([HINT_CLASS], HINT_CLASS), (['language-yaml'], 'language-yaml'),
                   (['language-c++'], 'language-c++'), (['instructor lab-hint'], 'instructor lab-hint'),
                   ([' instructor '], ' instructor '),               # all kept: the text as it came
                   (['instructor modal danger'], 'instructor'), (['modal'], None), (['hidden'], None),
                   (['Instructor'], None), (['language-'], None), (['language-' + 'x' * 41], None),
                   (['notice-bar focus'], None), ([''], None), (['   '], None), ([None], None)]
        # the two pairs of colours the agent writes for the fragments of an instructor and of a hint
        written = ['color:#b00020;background-color:#ffe3e3', 'color:#0b5d1e;background-color:#e2f4e5']
        styles = ([([value], value) for value in written]
                  + [(['color: red'], 'color: red'), (['text-align: center;'], 'text-align: center;'),
                     (['text-align:right'], 'text-align:right'), (['COLOR:Red'], 'COLOR:Red'),
                     (['color:red;;'], 'color:red;;'),
                     # what would cover the page, hide it, or ask another address
                     (['position:fixed;top:0;left:0;width:100%;height:100%'], None),
                     (['color:red;position:fixed'], 'color:red'),
                     (['text-align:center;color:#fff;display:none'], 'text-align:center;color:#fff'),
                     (['color:red !important'], None), (['color:red!important'], None),
                     (['background-color:url(https://elsewhere.example/)'], None), (['background:red'], None),
                     (['color:expression(alert(1))'], None), (['color:var(--accent)'], None),
                     (['color:rgb(1,2,3)'], None), (['color:red;/*x*/position:fixed'], 'color:red'),
                     (['color:red\\;position:fixed'], None),
                     (['color:red;background-image:url("a;b")'], 'color:red'),
                     (['text-align:middle'], None), (['z-index:99999'], None), (['font-size:400px'], None),
                     ([''], None), ([';'], None), ([None], None)])
        results = self.results(tmp_path, js, {'cleanClass': [args for args, _ in classes],
                                              'cleanStyle': [args for args, _ in styles]})
        self.check(results, 'cleanClass', classes)
        self.check(results, 'cleanStyle', styles)

    def test_the_elements_of_a_text(self, tmp_path, js):
        """What markdown writes is kept; an element that brings script, style, a frame, a form
        field or another document goes with what it holds; anything else is left out and its
        content stays, as a browser shows a tag it does not know."""
        markdown = ['p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'pre', 'code', 'em', 'strong', 'a',
                    'span', 'table', 'thead', 'tbody', 'tr', 'th', 'td', 'hr', 'br', 'blockquote', 'img', 'div']
        gone = ['script', 'style', 'template', 'title', 'head', 'textarea', 'select', 'option', 'optgroup',
                'datalist', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet', 'audio', 'video', 'canvas',
                'noscript', 'noembed', 'noframes', 'map', 'area']
        unwrapped = ['form', 'base', 'meta', 'link', 'input', 'button', 'label', 'body', 'html', 'fieldset',
                     'dialog', 'marquee', 'font', 'center', 'nav', 'section', 'address', 'interface', 'réseau',
                     # an <svg> or a <math> of a text is an element of another namespace: the module
                     # that reads the tree leaves it out with what it holds, whatever these tables say
                     'svg', 'math',
                     # no name of a plain object is a name of the tables
                     'constructor', '__proto__', 'toString', 'hasOwnProperty', 'valueOf', '']
        results = self.results(tmp_path, js, {
            'htmlAttributes': [[tag] for tag in markdown + gone + unwrapped],
            'htmlDropped': [[tag] for tag in markdown + gone + unwrapped]})
        kept = results['htmlAttributes']
        assert all(isinstance(value, list) for value in kept[:len(markdown)])
        assert kept[len(markdown):] == [None] * (len(gone) + len(unwrapped))
        assert results['htmlDropped'] == [False] * len(markdown) + [True] * len(gone) + [False] * len(unwrapped)
        own = dict(zip(markdown, kept))
        assert own['a'] == ['href'] and own['img'] == ['src', 'alt', 'width', 'height'] and own['p'] == []

    def test_the_attributes_of_a_text(self, tmp_path, js):
        table = [(['a', 'href', 'https://example.org'], 'https://example.org'), (['a', 'href', '#x'], '#labtext-x'),
                 (['a', 'href', 'javascript:alert(1)'], None), (['p', 'href', 'https://example.org'], None),
                 (['a', 'id', 'sec.2'], 'labtext-sec.2'), (['p', 'id', 'labs'], 'labtext-labs'),
                 (['a', 'name', 'labs'], None), (['img', 'name', 'getElementById'], None),
                 (['a', 'name', '7'], None), (['img', 'name', '0'], None),      # nor a name that is a number
                 (['span', 'class', 'instructor'], 'instructor'), (['code', 'class', 'language-sh'], 'language-sh'),
                 (['div', 'class', 'modal'], None),
                 (['span', 'style', 'color:#b00020;background-color:#ffe3e3'], 'color:#b00020;background-color:#ffe3e3'),
                 (['div', 'style', 'position:fixed;inset:0'], None),
                 (['p', 'title', 'x' * 1000], 'x' * 1000), (['p', 'title', 'x' * 1001], None),
                 (['img', 'src', PNG], PNG), (['img', 'src', SVG_ICON], None), (['img', 'src', '/api/projects'], None),
                 (['img', 'src', 'https://elsewhere.example/a.png'], None), (['img', 'srcset', PNG], None),
                 (['img', 'alt', 'a schema'], 'a schema'), (['img', 'width', '40'], '40'),
                 (['img', 'width', '100%'], None), (['img', 'height', '99999'], None), (['img', 'onerror', 'x()'], None),
                 (['td', 'colspan', '2'], '2'), (['td', 'colspan', '-1'], None), (['th', 'rowspan', '3'], '3'),
                 (['th', 'scope', 'col'], 'col'), (['th', 'scope', 'page'], None), (['td', 'scope', 'col'], None),
                 (['ol', 'start', '3'], '3'), (['ol', 'type', 'a'], 'a'), (['ol', 'type', 'disc'], None),
                 (['ol', 'reversed', 'whatever'], ''), (['details', 'open', 'x'], ''), (['li', 'value', '4'], '4'),
                 # an element that is not kept has no attribute; a kept one no handler, no target, no data
                 (['form', 'action', 'https://elsewhere.example/'], None), (['input', 'value', 'x'], None),
                 (['script', 'src', 'https://elsewhere.example/x.js'], None), (['a', 'onclick', 'x()'], None),
                 (['a', 'target', '_top'], None), (['a', 'download', 'x'], None), (['a', 'ping', '/x'], None),
                 (['a', 'rel', 'opener'], None), (['p', 'data-action', 'close'], None), (['p', 'tabindex', '0'], None),
                 (['div', 'contenteditable', ''], None), (['p', 'hidden', ''], None), (['p', 'is', 'x-own'], None),
                 (['p', 'lang', 'fr'], None), (['p', 'slot', 'x'], None), (['a', 'href', None], None),
                 (['span', 'style', 7], None)]
        results = self.results(tmp_path, js, {'cleanHtmlAttribute': [args for args, _ in table]})
        self.check(results, 'cleanHtmlAttribute', table)

    def test_the_pictures_of_a_text(self, tmp_path, js):
        table = [([PNG], PNG), (['data:image/jpeg;base64,AAAA'], 'data:image/jpeg;base64,AAAA'),
                 (['data:image/gif;base64,AAAA'], 'data:image/gif;base64,AAAA'),
                 (['data:image/webp;base64,AAAA'], 'data:image/webp;base64,AAAA'),
                 ([SVG_ICON], None),                                  # a drawing with a script of its own
                 (['data:image/png,AAAA'], None), (['data:image/png;base64,'], None),
                 (['data:image/png;base64,AA AA'], None), (['data:text/html;base64,AAAA'], None),
                 (['/static/img/sysreseval.svg'], None), (['img/x.png'], None),
                 (['https://elsewhere.example/a.png'], None), ([''], None), ([None], None)]
        results = self.results(tmp_path, js, {'cleanImageSource': [args for args, _ in table]})
        self.check(results, 'cleanImageSource', table)

    def test_the_drawing(self, tmp_path, js):
        """The elements and the attributes graphviz writes, each with a value of its kind; no
        style, no script, no link, no reference to another element or to an address."""
        kept = ['svg', 'g', 'title', 'path', 'polygon', 'polyline', 'ellipse', 'text', 'image']
        gone = ['script', 'style', 'foreignObject', 'a', 'use', 'animate', 'set', 'animateTransform', 'defs',
                'linearGradient', 'filter', 'mask', 'clipPath', 'pattern', 'symbol', 'marker', 'tspan', 'textPath',
                'switch', 'rect', 'circle', 'line', 'desc', 'metadata', 'view', 'constructor', '__proto__']
        written = [  # as graphviz writes them (what the schemas of the shipped labs hold)
            ['svg', 'width', '55pt'], ['svg', 'height', '54.8pt'], ['svg', 'viewBox', '0.00 0.00 55.00 54.80'],
            ['g', 'id', 'graph0'], ['g', 'class', 'graph'], ['g', 'class', 'node'], ['g', 'class', 'edge'],
            ['g', 'transform', 'scale(1 1) rotate(0) translate(4 50.8)'],
            ['polygon', 'fill', 'white'], ['polygon', 'stroke', 'transparent'],
            ['polygon', 'points', '-4,4 -4,-50.8 51,-50.8 51,4 -4,4'], ['polygon', 'stroke-width', '2'],
            ['path', 'd', 'M27,-21.8C27,-21.8 27,-10.2 27,-10.2'], ['path', 'fill', 'none'],
            ['path', 'stroke', '#000000'], ['path', 'stroke-width', '1.5'],
            ['ellipse', 'cx', '27'], ['ellipse', 'cy', '-18'], ['ellipse', 'rx', '27'], ['ellipse', 'ry', '18'],
            ['text', 'x', '27'], ['text', 'y', '-13.8'], ['text', 'text-anchor', 'middle'],
            ['text', 'font-family', 'Times,serif'], ['text', 'font-size', '14.00'], ['text', 'font-weight', 'bold'],
            ['text', 'fill', '#1a5fb4'], ['text', 'text-decoration', 'underline'], ['text', 'xml:space', 'preserve'],
            ['image', 'xlink:href', SVG_ICON], ['image', 'href', PNG], ['image', 'width', '36px'],
            ['image', 'height', '36px'], ['image', 'preserveAspectRatio', 'xMinYMin meet'], ['image', 'x', '9'],
            ['image', 'y', '-46.8']]
        refused = [
            ['path', 'fill', 'url(#gradient)'], ['path', 'stroke', 'url(https://elsewhere.example/)'],
            ['path', 'style', 'fill:red'], ['g', 'style', 'position:fixed'], ['g', 'onclick', 'x()'],
            # nor with a number, the value of an attribute that has no rule of its own
            ['g', 'style', '7'], ['path', 'style', '1'], ['g', 'onclick', '0'], ['svg', 'tabindex', '0'],
            ['svg', 'onload', 'x()'], ['svg', 'xmlns', 'http://www.w3.org/2000/svg'], ['svg', 'width', '100%'],
            ['svg', 'viewBox', '0 0 10'], ['g', 'class', 'modal'], ['g', 'transform', 'url(x)'],
            ['g', 'id', 'a b'], ['text', 'font-family', "x'; }"], ['text', 'x', '1e999'], ['text', 'x', 'calc(1)'],
            ['path', 'd', 'M0,0"><script>'], ['polygon', 'points', '0,0 url(x)'],
            ['image', 'xlink:href', 'https://elsewhere.example/a.svg'], ['image', 'xlink:href', '/api/projects'],
            ['image', 'href', 'javascript:alert(1)'], ['image', 'xlink:href', 'data:text/html;base64,AAAA'],
            ['image', 'xlink:href', 'data:image/svg+xml,<svg onload="x()"/>'], ['image', 'width', '100%'],
            ['a', 'xlink:href', SVG_ICON], ['use', 'href', '#x'], ['path', 'filter', 'url(#f)'],
            ['path', 'clip-path', 'url(#c)'], ['path', 'mask', 'url(#m)'], ['text', 'class', 'node'],
            ['path', 'd', None]]
        results = self.results(tmp_path, js, {
            'svgAttributes': [[tag] for tag in kept + gone],
            'cleanSvgAttribute': written + refused})
        assert all(isinstance(value, list) for value in results['svgAttributes'][:len(kept)])
        assert results['svgAttributes'][len(kept):] == [None] * len(gone)
        expected = [value if (tag, name) != ('g', 'id') else 'labtext-' + value for tag, name, value in written]
        got = results['cleanSvgAttribute']
        assert got[:len(written)] == expected
        assert [args for args, value in zip(refused, got[len(written):]) if value is not None] == []


class TestMarkupOfAHost:
    """The sources: one module turns markup into nodes, and every text or drawing a host sent
    goes through it."""

    @staticmethod
    def sources() -> dict:
        return {path: path.read_text(encoding='utf-8') for path in js_modules() if 'vendor' not in path.parts}

    def test_one_module_turns_markup_into_nodes(self):
        """No module but lab_html.js parses text as markup, serialises nodes, takes a node of
        another document or runs text as code: a text of a host cannot reach a page another way."""
        sources = self.sources()
        assert len(sources) > 60
        found = {(path.name, word) for path, text in sources.items() for word in MARKUP_SINKS if word in text}
        assert {name for name, _ in found} == {'lab_html.js'}
        assert {word for _, word in found} == {'innerHTML', 'DOMParser', 'createHTMLDocument'}
        module = (JS / 'lab_html.js').read_text(encoding='utf-8')
        code = '\n'.join(line.split('//')[0] for line in module.splitlines())
        # each once: the text of a lab in a document that runs nothing, the drawing in a parser
        assert code.count('innerHTML') == 1 and "box.innerHTML = typeof html === 'string' ? html : '';" in code
        assert code.count('createHTMLDocument') == 1
        assert "const parsed = document.implementation.createHTMLDocument('');" in code
        assert 'const box = parsed.createElement(' in code
        assert code.count('DOMParser') == 1 and "'image/svg+xml'" in code
        # every node of the page is made here, by name: nothing parsed is moved into it
        assert code.count('document.createElement(tag)') == 1 and code.count('document.createElementNS(SVG, tag)') == 1
        for moved in ('appendChild', 'cloneNode', 'replaceWith', 'replaceChildren', 'insertBefore'):
            assert moved not in code, moved
        # the parsed tree is read with the getters of the DOM, not by its own properties: a node of
        # it is never dereferenced (a form answers a property with its own field of that name)
        for read in ('node.', '.childNodes', '.children', '.firstChild;', '.nextSibling;', '.tagName', '.nodeName'):
            assert read not in code, read

    def test_no_template_marks_a_text_as_safe(self):
        for template in TEMPLATES.glob('*.html'):
            text = template.read_text(encoding='utf-8')
            assert not re.search(r'\|\s*safe\b', text) and 'autoescape' not in text and 'Markup(' not in text, template.name

    def test_every_text_of_a_lab_goes_through_it(self):
        sources = self.sources()
        users = {path.name for path, text in sources.items() if "lab_html.js'" in text}
        assert users == LAB_HTML_USERS
        calls = {
            'open.js': 'setLabHtml(readmeElement, html);',
            'form.js': 'setLabHtml(div, chunk.html);',
            'hint_dialog.js': 'setLabHtml(text, html);',
            'questions.js': 'setLabHtml(text, question.description_html);',
            'informations.js': 'setLabHtml(content, project.informations_html);',
            'evaluation.js': 'setLabHtml(hints, project.hints_text_html);',
            'svgpanzoom.js': 'const svg = labSvg(svgText);',
        }
        by_name = {path.name: text for path, text in sources.items() if path.name in LAB_HTML_USERS}
        for name, call in calls.items():
            assert by_name[name].count(call) == 1, name
        # the fields the agent renders are read nowhere else (the tree keeps the README of a
        # directory as data, the Questions tab hands the text of the hints to the dialog)
        readers = {path.name for path, text in sources.items()
                   if re.search(r'\b(?:informations_html|description_html|hints_text_html|readme_html)\b', text)}
        assert readers == {'evaluation.js', 'informations.js', 'questions.js', 'tree.js', 'hint_dialog.js'}

    def test_no_id_of_a_page_has_the_prefix_of_the_texts(self):
        """An id of a text of a lab gets a prefix no id of the pages has: a text cannot take
        the place of an element a module looks up."""
        for path in (*TEMPLATES.glob('*.html'), *self.sources()):
            if path.name != 'lab_html_model.js':
                assert 'labtext-' not in path.read_text(encoding='utf-8'), path.name
        css = (STATIC / 'css' / 'sre.css').read_text(encoding='utf-8')
        assert 'labtext-' not in css

    def test_the_logout_is_a_request_then_a_navigation(self):
        """The Logout button: the session ended by POST /api/logout and the page going itself
        where the answer says (a browser checks the redirect that answers a form against
        form-action, hop by hop); the form is what is left when the request fails."""
        logout = (JS / 'logout.js').read_text(encoding='utf-8')
        body = logout[logout.index('  const logout = async () => {'):]
        body = body[:body.index('\n  };\n')]
        assert "answer = await api.post('/api/logout');" in body
        assert body.index('await api.post(') < body.index('} catch (e) {') < body.index('form.submit();') \
            < body.index('return;') < body.index('window.location.assign(')
        assert "window.location.assign(target || siteUrl('/login'));" in body
        assert logout.count('form.submit()') == 1 and logout.count('window.location') == 1


# ---------------------------------------------------------------------------------------------
# the re-evaluations on the Archives page: where the results of an evaluation came from, and
# the re-evaluations of a host the portal refused
# ---------------------------------------------------------------------------------------------

RE_EVALUATION_MODEL_RUNNER = """\
// argv: {details: [...], statuses: [...]}
const {reEvaluationOf, refusedHosts, refusedText} = await import('./re_evaluation_model.js');
const input = JSON.parse(process.argv[2]);
process.stdout.write(JSON.stringify({
  found: input.details.map(reEvaluationOf),
  nothing: [reEvaluationOf(undefined), refusedHosts(undefined)],
  // the clock of the host that graded again, read as a local time
  local: [new Date(2026, 10, 10, 9, 0, 0).getTime(), new Date(2026, 1, 28, 23, 59, 58).getTime()],
  refused: input.statuses.map(refusedHosts),
  texts: input.statuses.map((status) => refusedText(refusedHosts(status))),
}));
"""
RE_EVALUATION_CAPTION_RUNNER = """\
// argv: {lang, catalog, found}: what the caption of the dialog says of each
const input = JSON.parse(process.argv[2]);
globalThis.document = {documentElement: {lang: input.lang}};
globalThis.fetch = async () => ({ok: true, json: async () => input.catalog});
const {init} = await import('./i18n.js');
await init();
const {_, format} = await import('./i18n.js');
// (archive_detail.js imports the page: its sentence is run from its source)
const reEvaluationText = new Function('_', 'format', `return ${input.source}`)(_, format);
process.stdout.write(JSON.stringify({
  texts: input.found.map(reEvaluationText),
  date: new Date(input.found[0].at).toLocaleString(),
}));
"""


class TestReEvaluations:
    """The re-evaluations on the Archives page: the pure reader of the details of a row and of
    the state of the table under the ``js`` runtime, the sentence of the caption in each
    language, and what the modules rely on."""

    AT = 1794300000
    #: (the details of a row, what the dialog is told) -- `local`: the index of the local time
    DETAILS = [
        # replaced by the portal of this version: its host and its clock, whatever the host says
        ({'updated_from': 'a02', 'updated_at': AT, 're_eval_date': '2026-11-10T09:00:00.123456'},
         {'at': AT * 1000, 'host': 'a02'}),
        ({'updated_from': 'a02', 'updated_at': AT}, {'at': AT * 1000, 'host': 'a02'}),
        # replaced before the portal wrote where from: the date of the host alone
        ({'re_eval_date': '2026-11-10T09:00:00.123456'}, {'local': 0, 'host': ''}),
        ({'re_eval_date': '2026-02-28T23:59:58', 'updated_from': None, 'updated_at': None}, {'local': 1, 'host': ''}),
        # what cannot be read is no date, the re-evaluation is told all the same
        ({'re_eval_date': 'yesterday'}, {'at': None, 'host': ''}),
        ({'re_eval_date': '2026-11-10'}, {'at': None, 'host': ''}),
        ({'updated_from': 'a02'}, {'at': None, 'host': 'a02'}),
        ({'updated_from': 'a02', 'updated_at': '1794300000'}, {'at': None, 'host': 'a02'}),
        ({'updated_from': 'a02', 'updated_at': 0, 're_eval_date': '2026-11-10T09:00:00'}, {'local': 0, 'host': 'a02'}),
        ({'updated_from': 7, 'updated_at': AT}, {'at': AT * 1000, 'host': ''}),
        ({'updated_from': ['a02'], 'updated_at': -5}, None),
        # never re-evaluated
        ({'re_eval_date': None, 'elements': []}, None), ({}, None), ({'re_eval_date': ''}, None),
        (None, None), ('a02', None), (['updated_from'], None), (7, None),
    ]
    STATUSES = [
        ({'collector': {'refused': [{'host': 'a02', 'count': 3, 'age_s': 12}, {'host': 'b01', 'count': 1, 'age_s': 0}]}},
         [{'host': 'a02', 'count': 3}, {'host': 'b01', 'count': 1}], 'a02 (3), b01 (1)'),
        ({'collector': {'refused': [{'host': 'a02', 'count': 1}]}, 'last_error': 'down'}, [{'host': 'a02', 'count': 1}], 'a02 (1)'),
        # nothing refused, a portal of before, the table without a collector, anything else
        ({'collector': {'refused': []}}, [], ''), ({'collector': {'hosts': 2}}, [], ''), ({'connected': True}, [], ''),
        ({'collector': None}, [], ''), ({'collector': {'refused': 'a02'}}, [], ''), (None, [], ''), ('x', [], ''),
        # entries that are none are left out
        ({'collector': {'refused': [{'host': '', 'count': 2}, {'host': 'a02', 'count': 0}, {'host': 'a02'}, 'a02', None,
                                    {'host': 3, 'count': 1}, {'host': 'c03', 'count': '4'}, {'host': 'd04', 'count': 2}]}},
         [{'host': 'd04', 'count': 2}], 'd04 (2)'),
    ]
    MESSAGES = ('re-evaluated {date} from the host {host}', 're-evaluated {date}')
    NOTICE = ('Re-evaluations were refused in the last hour: {hosts}. A host replaces only the evaluations it reported '
              'itself, unless [archives] update_hosts of web.toml names it.')
    WORDS = {
        'fr': ("réévalué le {date} depuis l'hôte {host}", 'réévalué le {date}'),
        'de': ('neu bewertet am {date} vom Rechner {host}', 'neu bewertet am {date}'),
    }

    def test_model(self, tmp_path, js):
        runner = js_project(tmp_path, RE_EVALUATION_MODEL_RUNNER, 're_evaluation_model.js')
        out = json.loads(js.run(tmp_path, runner, json.dumps({'details': [d for d, _ in self.DETAILS],
                                                              'statuses': [s for s, _, _ in self.STATUSES]})))
        expected = [None if e is None else {'at': out['local'][e['local']] if 'local' in e else e['at'], 'host': e['host']}
                    for _, e in self.DETAILS]
        assert out['found'] == expected
        assert out['nothing'] == [None, []]
        assert out['refused'] == [hosts for _, hosts, _ in self.STATUSES]
        assert out['texts'] == [text for _, _, text in self.STATUSES]

    def test_the_model_is_pure(self):
        model = (JS / 're_evaluation_model.js').read_text(encoding='utf-8')
        assert 'import ' not in model and 'document' not in model and 'fetch' not in model
        assert re.findall(r'^export function (\w+)', model, re.M) == ['reEvaluationOf', 'refusedHosts', 'refusedText']

    @pytest.mark.parametrize('lang', ['en', 'fr', 'de'])
    def test_the_sentence_of_the_caption(self, tmp_path, js, lang):
        import gettext
        catalog = {}
        if lang != 'en':
            translation = gettext.translation('sreweb', localedir=str(ROOT / 'locale'), languages=[lang])
            catalog = {msgid: translation.gettext(msgid) for msgid in self.MESSAGES}
            assert tuple(catalog[msgid] for msgid in self.MESSAGES) == self.WORDS[lang]
            assert translation.gettext(self.NOTICE) != self.NOTICE and '{hosts}' in translation.gettext(self.NOTICE)
            assert '[archives] update_hosts' in translation.gettext(self.NOTICE)
        dialog = (JS / 'archive_detail.js').read_text(encoding='utf-8')
        source = re.search(r'^export (function reEvaluationText\(again\) \{\n.*?\n\})\n', dialog, re.M | re.S).group(1)
        runner = js_project(tmp_path, RE_EVALUATION_CAPTION_RUNNER, 'i18n.js')
        found = [{'at': self.AT * 1000, 'host': 'a02'}, {'at': self.AT * 1000, 'host': ''}, {'at': None, 'host': 'a02'},
                 {'at': None, 'host': ''}]
        out = json.loads(js.run(tmp_path, runner, json.dumps({'lang': lang, 'catalog': catalog, 'source': source,
                                                              'found': found})))
        with_host, alone = self.WORDS.get(lang, self.MESSAGES)
        date = out['date']
        assert date and out['texts'] == [
            with_host.format(date=date, host='a02'), alone.format(date=date),
            ' '.join(with_host.format(date='', host='a02').split()), alone.format(date='').strip()]

    def test_what_the_modules_rely_on(self):
        dialog = (JS / 'archive_detail.js').read_text(encoding='utf-8')
        page = (JS / 'archives.js').read_text(encoding='utf-8')
        assert "import {reEvaluationOf} from './re_evaluation_model.js';" in dialog
        assert "import {refusedHosts, refusedText} from './re_evaluation_model.js';" in page
        # the caption: after the start of the project, before the errors
        started, again, errors = (dialog.index(text) for text in (
            "texts.push(format(_('project started {date}')", 'texts.push(reEvaluationText(again));',
            "texts.push(format(_('{errors} error(s), {warnings} warning(s)')"))
        assert started < again < errors and 'const again = reEvaluationOf(details);' in dialog
        for msgid in self.MESSAGES:
            assert f"_('{msgid}')" in dialog
        # the notice: beside the one of a database that does not answer, never in its place
        assert f"_('{self.NOTICE}')" in page and 'const refused = refusedHosts(status);' in page
        assert "showNotice(texts.join(' '), {error: texts.length > 0});" in page
        # no other module reads these details
        users = {path.name for path in JS.glob('*.js')
                 if re.search(r'\bupdated_(from|at)\b|collector\.refused', path.read_text(encoding='utf-8'))}
        assert users == {'re_evaluation_model.js'}
