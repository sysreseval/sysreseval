"""HTTP by hand: requests typed, an API, sessions, caches, CORS, clients that cope, for those who will write web
applications.

What the lab teaches: what a browser, a server and the caches between them say to each other, and which header does
what.  The students type requests, drive an API with ``curl`` and ``jq``, then write the headers themselves in small
servers in Python, where a framework would hide them.

Machines, all on one switch: ``dev`` (base13), where the students work, in ``/root/web``, with Firefox; ``site``
(base13, no terminal), given: four web sites at one address, and ``try-server``, which plays difficult clients against
the servers of the students.  Hidden: ``judge`` (base13), where the evaluation runs copies of the files.

Parts: 1 three requests written by hand and a trail to follow, 16 - 2 an API with ``curl``, then ``sync.sh``, 20 -
3 ``members.py`` (sessions) and ``gate.py`` (Basic, tokens), 18 - 4 ``fresh.sh`` and ``cached.py``, 16 - 5 ``cors.py``,
16 - 6 ``harvest.py`` and ``order.py``, clients of a server that fails, 14 - 7 three given programs with one fault each,
15 = 115.  Bonuses: ``ws`` +6 (WebSocket), ``ranges`` +4, ``events`` +4 (server-sent events), ``speak`` +4
(negotiation).

Grading: by what the files do in front of a partner (``lib/webprog_probe.py``, run once per evaluation on ``judge``; it
prints facts, ``webprog.Report`` reads them): a strict server for the requests, a browser that follows the CORS rules, a
cache, a server that is busy or loses its answers.  Any way of writing a program is accepted.  The API of part 2 is read
on ``site``.  The two words of the trail are the only form.

Independence: a skeleton holds the addresses and the statuses to answer; ``web.py`` (``lib/webprog_server.py``) sends
what a program returns and sets no header but ``Date`` and ``Content-Length``; the programs of part 7 are written
without it.

States: ``initial``; ``solve_part1`` ... ``solve_part7``, ``solve_bonus_ws``, ``solve_bonus_ranges``,
``solve_bonus_events``, ``solve_bonus_speak``, each the solution of its part alone; ``final``, all of them.  ``save`` /
``restore`` keep the files and the content of the API.

The file is called like a package of Python: harmless, a lab is loaded by its path and its directory is never searched.
The library beside it must not be (``webprog``).  Written in English first, its French in ``_TRANSLATIONS['fr']``;
identifiers and the files of the machines in English.
"""
import ast
import difflib
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlencode

import netprog
import webprog
from SRE.lib_sre import (Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle,
                         info_toc)
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s

default_language = "en"
tr = make_tr(default_language)

title = tr("HTTP by hand (requests, APIs, sessions, caches, CORS, clients that cope)",
           fr="HTTP à la main (requêtes, API, sessions, caches, CORS, clients robustes)")
lab_version = "1.1"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 60
eval_interval_without_exam_mode = 300
eval_before_exit = True
allow_save_restore = True
# the export replays `initial`: it would give away the words of part 1, the faults of part 7 and the evaluation's tool
export_kathara_project = False

BASE = sre_docker_image("base13")
MACHINES = ("dev", "site", "judge")
VISIBLE = ("dev", "site")
SITES = ("www", "api", "depot", "news")                 # the names of the machine site

DIRECTORY = webprog.DIRECTORY
GIVEN = f"{DIRECTORY}/given"                            # the files as they were at the start
WEB_SOURCE = "webprog_server.py"                        # in lib/: the web.py of the students
JUDGE_TIMEOUT = 100                                     # an evaluation takes less than 20 s; programs that hang, more

# ---------------------------------------------------------------------------
# The files: what the students receive, and the solutions
# ---------------------------------------------------------------------------
# QQnameQQ: a word, a number or a table drawn for the project (fill())

_MAIN = '''

if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
'''

SKELETONS = {
    "sync.sh": '''#!/bin/bash
# sync.sh FILE URL: makes the collection at URL hold exactly the objects of FILE.
#
# FILE: a JSON array of objects with their "code", as a GET on URL shows them.
# URL: a collection, for example http://depot.QQdomainQQ/QQnameQQ
#
# - an object of FILE that the server does not have is created, under the same code
# - one that differs is replaced; one that is the same is left alone, without any request that writes
# - one that is not in FILE is deleted
# Exit status: 0; anything else, with a message, as soon as the server refuses something or cannot be read.
file=$1
url=$2

echo "sync.sh: not written yet" >&2
exit 1
''',
    "members.py": '''#!/usr/bin/env python3
"""members.py PORT: a site where each member has a page.

GET  /login    the form
POST /login    its two fields, "login" and "password".
               Right: 303 to /me, with a cookie "QQcookieQQ" that names a new session.
               Wrong: 403 and the form again, no cookie.
GET  /me       the page of the member whose session it is.  No session, or one that is not open: 303 to /login.
POST /logout   closes this session, and no other one: 303 to /login.  The browser is told to forget the cookie.

The cookie: for all the pages of the site, for QQlifeQQ seconds, never shown to the scripts of a page, not sent with a
form that comes from another site.  Its value says nothing of the member and cannot be guessed.
"""
import secrets
import sys

from web import Answer, run

MEMBERS = QQmembersQQ
LIFE = QQlifeQQ                             # seconds
HTML = {"Content-Type": "text/html; charset=utf-8"}
LOGIN = """<!doctype html><title>Members</title>
<form method="post" action="/login">
<input name="login" placeholder="login"> <input name="password" type="password"> <button>Sign in</button>
</form>
"""
PAGE = """<!doctype html><title>Members</title>
<h1>Hello {name}</h1>
<form method="post" action="/logout"><button>Sign out</button></form>
"""

sessions = {}                           # what the server remembers: {name of the session: login}


def sign_in(request):
    """The answer to POST /login; request.form holds the fields."""
    raise NotImplementedError("step 1: compare the password, open a session, send the cookie")


def member(request):
    """The login of the member whose session it is, None without an open session; see request.cookies."""
    raise NotImplementedError("step 2")


def sign_out(request):
    """The answer to POST /logout."""
    raise NotImplementedError("step 3: forget the session here, and make the browser forget the cookie")


def answer(request):
    if request.path == "/login":
        return sign_in(request) if request.method == "POST" else Answer(200, HTML, LOGIN)
    if request.path == "/logout" and request.method == "POST":
        return sign_out(request)
    if request.path == "/me":
        login = member(request)
        if login is None:
            return Answer(303, {"Location": "/login"})
        return Answer(200, HTML, PAGE.format(name=MEMBERS[login][1]))
    return Answer(404, {"Content-Type": "text/plain"}, "nothing here\\n")


def main(port):
    run(port, answer)
''' + _MAIN,
    "gate.py": '''#!/usr/bin/env python3
"""gate.py PORT [LIFETIME]: an API for programs, which have neither a form nor a session.

GET    /report  with a name and a password (Basic): 200 and the report
POST   /token   with a name and a password (Basic): 200 and a JSON object,
                {"access_token": a new token, "token_type": "Bearer", "expires_in": LIFETIME}
                For both, when the name or the password is missing or wrong:
                401 and the header WWW-Authenticate: Basic realm="QQrealmQQ"
GET    /items   with a token (Bearer): 200 and the list, in JSON
DELETE /items   with a token of the administrator: 204, the list is empty.  With the token of somebody else: 403
                For both, without a token, or with one that is unknown or over:
                401 and the header WWW-Authenticate: Bearer

A token lives LIFETIME seconds (QQgate_lifeQQ when it is not given) and cannot be guessed.
"""
import base64
import json
import secrets
import sys
import time

from web import Answer, run

PASSWORDS = QQpasswordsQQ
ADMINISTRATOR = "QQadministratorQQ"
REPORT = "QQreportQQ\\n"
JSON = {"Content-Type": "application/json"}
TEXT = {"Content-Type": "text/plain; charset=utf-8"}

lifetime = QQgate_lifeQQ
items = QQgoodsQQ
tokens = {}                             # what the server remembers: {token: (login, when it is over)}


def person(request):
    """The login that the header Authorization proves with a password, None otherwise."""
    raise NotImplementedError("step 1: Basic, a space, then login:password in base64")


def holder(request):
    """The login of the token of the header Authorization, None without a token that is still good."""
    raise NotImplementedError("step 3: Bearer, a space, then the token")


def answer(request):
    raise NotImplementedError("step 2: /report and /token; step 4: /items")


def main(port, seconds=lifetime):
    global lifetime
    lifetime = int(seconds)
    run(port, answer)
''' + _MAIN,
    "fresh.sh": '''#!/bin/bash
# fresh.sh URL FILE: FILE becomes a copy of the document at URL, downloaded only when it is not the same any more.
#
# - the first time, or when FILE is gone: downloads it, and keeps its ETag in FILE.etag
# - then: asks with this ETag; the server answers 304, without the document, as long as nothing changed
# - an error (a status 4xx or 5xx, no server, a download that is cut): FILE stays as it was, a message, a status other
#   than 0; the next run repairs everything
# Exit status 0: FILE is what the server has.
url=$1
file=$2

echo "fresh.sh: not written yet" >&2
exit 1
''',
    "cached.py": '''#!/usr/bin/env python3
"""cached.py PORT FILE: a page, and what the caches may do with it.

GET /                the content of FILE, in HTML, with its version (ETag).  Everybody may keep it, but must ask before
                     each use whether it is still good; the answer is then 304, without the page, when the version that
                     the client has (If-None-Match) is the right one.
PUT /                replaces FILE by the body of the request, only if the client had the present version (If-Match):
                     204.  It had another one: 412.  It does not say which one: 428.  In both cases FILE stays.
GET QQscriptQQ    a script.  Its name changes with its content: it is good for one year, for everybody.
GET /me              the page of one person: the cache of a proxy, which serves other people too, must not keep it.
"""
import hashlib
import re
import sys
import threading

from web import Answer, run

HTML = {"Content-Type": "text/html; charset=utf-8"}
SCRIPT = "document.title += ' - ready'\\n"
ME = "<p>Your next appointment: Monday, 9:15</p>\\n"

lock = threading.Lock()                 # with lock: one request at a time reads or writes FILE


def version(data):
    """The ETag of these bytes, with its quotes."""
    raise NotImplementedError("step 1: another content, another version; the same content, the same version")


def names(header, tag):
    """Whether the value of If-None-Match (None when there is none) names this version."""
    raise NotImplementedError('step 2: "a"   "a", "b"   W/"a"   *')


def answer(request, path):
    raise NotImplementedError("steps 3 to 5")


def main(port, path):
    run(port, lambda request: answer(request, path))
''' + _MAIN,
    "cors.py": '''#!/usr/bin/env python3
"""cors.py PORT: an API that the scripts of other sites call, from the browsers of their visitors.

GET /stock         QQstockQQ and a header QQexposedQQ, the sum
GET /stock/QQitemQQ   {"left": QQleftQQ}; 404 and a JSON object for a name that does not exist
PUT /stock/QQitemQQ   {"left": 41}: 200 and the same object
GET /me            {"visitor": the value of the cookie "visitor"}

api() does all this.  answer() must add what the browsers want before they let a page of another site use it:
- the pages of these two origins may use everything above, with the cookies of the visitor:
      QQallowed_firstQQ
      QQallowed_secondQQ
  They may send the headers Content-Type and QQtokenQQ, and their scripts read QQexposedQQ.  They read
  the errors (404) as well.  Nothing more: in particular no DELETE.
- the pages of any other origin get nothing.
"""
import json
import sys

from web import Answer, run

ALLOWED = ("QQallowed_firstQQ", "QQallowed_secondQQ")

stock = QQstockQQ


def api(request):
    """The API, for a client that is not a page of another site."""
    status, found, headers = 200, {"error": "nothing here"}, {"Content-Type": "application/json"}
    name = request.path.removeprefix("/stock/")
    if request.path == "/stock" and request.method == "GET":
        found = stock
        headers["QQexposedQQ"] = sum(stock.values())
    elif request.path == "/me" and request.method == "GET":
        found = {"visitor": request.cookies.get("visitor")}
    elif name in stock and request.method in ("GET", "PUT"):
        if request.method == "PUT":
            stock[name] = json.loads(request.body)["left"]
        found = {"left": stock[name]}
    else:
        status = 404
    return Answer(status, headers, json.dumps(found) + "\\n")


def answer(request):
    raise NotImplementedError("step 1: the header Origin; step 2: OPTIONS; step 3: what the caches must know")


def main(port):
    run(port, answer)
''' + _MAIN,
    "harvest.py": '''#!/usr/bin/env python3
"""harvest.py URL: prints the names of all the records of a list, one per line.

The list comes in pages, {"items": [{"name": ...}, ...]}.  The header Link of a page gives the address of the next one:
Link: </records?after=a1b2c3>; rel="next".  The last page has no such link.  The addresses are the server's business:
the program never builds one.

What can go wrong, page by page:
- 429: too many requests.  Wait the number of seconds of Retry-After, then ask again.
- 5xx, no answer for 2 seconds, or an answer that is cut: ask again after QQdelayQQ s, then twice as long each time.
  After QQtriesQQ requests for the same page, give up: a message, status 3.
- any other 4xx: the request is wrong, and will be wrong again: a message, status 4, at once.
"""
import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin

TRIES = QQtriesQQ                               # requests for one page
DELAY = QQdelayQQ                             # seconds, before the second one
SILENCE = 2                             # seconds


class Stop(Exception):
    """raise Stop(status, message): the program must end."""


def following(url, link):
    """The address of the page after url; link: the value of its header Link, None when there is none."""
    raise NotImplementedError("step 2: there may be several links, and the address may be relative")


def get(url):
    """One page: its JSON object and its header Link.  Raises Stop."""
    raise NotImplementedError("step 1: one request; step 3: the others")


def main(url):
    try:
        while url:
            page, link = get(url)
            for record in page["items"]:
                print(record["name"], flush=True)
            url = following(url, link)
    except Stop as stop:
        print(stop.args[1], file=sys.stderr)
        return stop.args[0]
    return 0
''' + _MAIN,
    "order.py": '''#!/usr/bin/env python3
"""order.py URL ITEM: orders one thing, once, and prints the number of the order.

The request: POST, {"item": ITEM} in JSON.  The answer: 201 and {"number": 1234, "item": ITEM}.

When no answer comes, nobody knows whether the order was taken.  For this the server reads a header Idempotency-Key, any
text of 8 to 64 characters: requests with the same key are one and the same order, and get the same answer.

- 5xx, no answer for 2 seconds, or an answer that is cut: the same order again, after QQdelayQQ s, then twice as long
  each time.  After QQtriesQQ requests, give up: a message, status 3.
- 4xx: a message, status 4, at once.
Each run of the program is a new order, even for the same thing.
"""
import http.client
import json
import sys
import time
import urllib.error
import urllib.request
import uuid

TRIES = QQtriesQQ                               # requests
DELAY = QQdelayQQ                             # seconds, before the second one
SILENCE = 2                             # seconds


def main(url, item):
    raise NotImplementedError("one key for the run, then the requests")
''' + _MAIN,
    "ws.py": '''#!/usr/bin/env python3
"""ws.py PORT: a WebSocket server.

GET /chat opens the conversation (101).  Any other request: 426 with the header Upgrade: websocket.
- to a text T, the server answers with one text: "QQws_wordQQ", a space, and T written backwards
- to a ping, a pong with the same content
- to a close frame, a close frame; then the connection ends
A text comes in one frame, of up to 65535 bytes.
"""
import base64
import hashlib
import sys

from web import Answer, run

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TEXT, CLOSE, PING, PONG = 1, 8, 9, 10


def accept(key):
    """The value of Sec-WebSocket-Accept for this Sec-WebSocket-Key."""
    raise NotImplementedError("step 1")


def read_frame(connection):
    """The next frame: its kind and its content, unmasked."""
    raise NotImplementedError("step 2: connection.read(n) gives n bytes, less when the client is gone")


def write_frame(connection, kind, data):
    raise NotImplementedError("step 3: connection.write(bytes)")


def chat(connection):
    """The conversation, once the connection is open; the connection is closed when this function returns."""
    raise NotImplementedError("step 4")


def answer(request):
    raise NotImplementedError("step 1: Answer(101, headers, chat)")


def main(port):
    run(port, answer)
''' + _MAIN,
    "ranges.py": '''#!/usr/bin/env python3
"""ranges.py PORT: a file that can be downloaded in several times.

GET /file          200, the whole file, its version (ETag: TAG), and Accept-Ranges: bytes
With Range, for one part:
    bytes=0-99     206, the first 100 bytes, and the header Content-Range: bytes 0-99/2000
    bytes=1700-    206, from this place to the end; the same when the last number is beyond the end
    bytes=-70      206, the last 70 bytes
    bytes=2000-    416, this place is after the end: Content-Range: bytes */2000
With If-Range as well: the range counts only if this version is the right one; otherwise 200 and the whole file.
A header Range that is none of these forms is ignored.
"""
import re
import sys

from web import Answer, run

CONTENT = b"".join(b"line %04d\\n" % number for number in range(200))
TAG = '"QQrange_tagQQ"'


def place(header, size):
    """The first and the last byte asked for, None to send the whole file.  Raises IndexError after the end."""
    raise NotImplementedError("step 1")


def answer(request):
    raise NotImplementedError("step 2: 200, 206, 416; step 3: If-Range")


def main(port):
    run(port, answer)
''' + _MAIN,
    "events.py": '''#!/usr/bin/env python3
"""events.py PORT: news sent to the pages that listen, without their asking.

POST /publish      a text: one more news; 204
GET  /news         text/event-stream: every news since the first one, then each new one at once, for as long as the page
                   stays.  An event has a number (id: 1, 2, 3...) and the text (data:), which may have several lines.
                   With the header Last-Event-ID, only the news after this number.
GET  /             a page that listens to /news, for your browser: it is given, see main()
"""
import sys
import threading

from web import Answer, run

news = []                               # the texts, in order
changed = threading.Condition()         # with changed: ...  protects news; wait_for() and notify_all()
HTML = {"Content-Type": "text/html; charset=utf-8"}
PAGE = """<!doctype html><title>News</title>
<h1>News</h1>
<pre id="log"></pre>
<script>
const tell = text => { document.getElementById("log").append(text + "\\\\n") }
const source = new EventSource("/news")
source.onmessage = event => tell(event.lastEventId + ": " + event.data)
source.onerror = () => tell("(the connection is lost)")
</script>
"""


def event(number, text):
    """The lines of one event."""
    raise NotImplementedError("step 1")


def stream(last):
    """A generator: yields the events after the number last, waits for the next ones, and never ends."""
    raise NotImplementedError("step 2")


def answer(request):
    raise NotImplementedError("step 3: Answer(200, headers, stream(...)) sends each piece at once")


def main(port):
    run(port, lambda request: Answer(200, HTML, PAGE) if request.path == "/" else answer(request))
''' + _MAIN,
    "speak.py": '''#!/usr/bin/env python3
"""speak.py PORT: one address, several languages, and answers that weigh less.

GET /   the text in one of the languages of TEXTS, and Content-Language.
        Accept-Language: "QQsecondQQ;q=0.3, QQthirdQQ-CH;q=0.8" wants QQthirdQQ (QQthirdQQ-CH is a kind of QQthirdQQ);
        q is 1 when it is not said, and 0 means "not this one".  Nothing that suits, or no header: the first of TEXTS.
        Accept-Encoding: compressed with gzip when the client accepts it (and Content-Encoding says so), else as it is.
"""
import gzip
import sys

from web import Answer, run

TEXTS = QQtextsQQ


def wishes(header):
    """What an Accept-... header asks for, the best first: [(name in lower case, q), ...]."""
    raise NotImplementedError("step 1")


def language(header):
    """The language to answer in."""
    raise NotImplementedError("step 2")


def answer(request):
    raise NotImplementedError("step 3: the language; step 4: gzip; step 5: what the caches must know")


def main(port):
    run(port, answer)
''' + _MAIN,
}


def _unfinished(source: str) -> list:
    """The names of the functions a skeleton leaves to write, in their order."""
    return [node.name for node in ast.parse(source).body
            if isinstance(node, ast.FunctionDef) and "NotImplementedError" in ast.get_source_segment(source, node)]


def _solution(name: str, *functions: str) -> str:
    """The skeleton of a program with the functions given in place of those it leaves to write."""
    source = SKELETONS[name]
    unfinished = _unfinished(source)
    start = source.index(f"\ndef {unfinished[0]}(")
    after = [ast.get_source_segment(source, node) + "\n" for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name not in unfinished
             and source.index(f"\ndef {node.name}(") > start]
    return source[:start] + "\n" + "\n\n".join([*functions, *after]) + _MAIN


def _script(name: str, body: str) -> str:
    """The skeleton of a shell script with these lines in place of the two last ones."""
    source = SKELETONS[name]
    return source[:source.index('\necho "')] + "\n" + body


SYNC = '''set -euo pipefail                       # any command that fails ends the script

by_code='map({(.code): del(.code)}) | add // {}'     # the array becomes {code: the other fields}
wanted=$(jq "$by_code" "$file")
there=$(curl -sSf "$url" | jq "$by_code")

compare() { jq -rn --argjson wanted "$wanted" --argjson there "$there" "$@"; }

for code in $(compare '$wanted | keys[] | select($wanted[.] != $there[.])'); do
  compare --arg code "$code" '$wanted[$code]' | curl -sSf -X PUT --json @- -o /dev/null "$url/$code"
done
for code in $(compare '$there | keys[] | select($wanted[.] == null)'); do
  curl -sSf -X DELETE "$url/$code"
done
'''

FRESH = '''set -euo pipefail

if [ ! -e "$file" ]; then
  rm -f "$file.etag"                    # the version of a file that is gone means nothing
fi
status=$(curl -sSf --etag-compare "$file.etag" --etag-save "$file.etag.new" -o "$file.new" -w '%{http_code}' "$url")
if [ "$status" = 200 ]; then            # 304: nothing to do
  mv "$file.new" "$file"
  mv "$file.etag.new" "$file.etag"
fi
'''

MEMBERS = ('''def cookie(value, life):
    return f"QQcookieQQ={value}; Path=/; Max-Age={life}; HttpOnly; SameSite=Lax"
''', '''def sign_in(request):
    """The answer to POST /login; request.form holds the fields."""
    login = request.form.get("login")
    if login not in MEMBERS or request.form.get("password") != MEMBERS[login][0]:
        return Answer(403, HTML, LOGIN)
    session = secrets.token_urlsafe(32)
    sessions[session] = login
    return Answer(303, {"Location": "/me", "Set-Cookie": cookie(session, LIFE)})
''', '''def member(request):
    """The login of the member whose session it is, None without an open session; see request.cookies."""
    return sessions.get(request.cookies.get("QQcookieQQ"))
''', '''def sign_out(request):
    """The answer to POST /logout."""
    sessions.pop(request.cookies.get("QQcookieQQ"), None)
    return Answer(303, {"Location": "/login", "Set-Cookie": cookie("", 0)})
''')

GATE = ('''def proof(request, scheme):
    """What follows the name of this scheme in the header Authorization, "" otherwise."""
    name, _, value = (request.headers.get("Authorization") or "").partition(" ")
    return value.strip() if name.lower() == scheme else ""
''', '''def person(request):
    """The login that the header Authorization proves with a password, None otherwise."""
    try:
        login, _, password = base64.b64decode(proof(request, "basic")).decode().partition(":")
    except ValueError:                          # not base64, or not a text
        return None
    return login if login in PASSWORDS and PASSWORDS[login] == password else None
''', '''def holder(request):
    """The login of the token of the header Authorization, None without a token that is still good."""
    login, end = tokens.get(proof(request, "bearer"), (None, 0))
    return login if time.time() < end else None
''', '''def answer(request):
    if request.path in ("/report", "/token"):
        login = person(request)
        if login is None:
            return Answer(401, {**TEXT, "WWW-Authenticate": 'Basic realm="QQrealmQQ"'}, "a name and a password\\n")
        if request.path == "/report":
            return Answer(200, TEXT, REPORT)
        token = secrets.token_urlsafe(32)
        tokens[token] = (login, time.time() + lifetime)
        return Answer(200, {**JSON, "Cache-Control": "no-store"},
                      json.dumps({"access_token": token, "token_type": "Bearer", "expires_in": lifetime}))
    if request.path == "/items":
        login = holder(request)
        if login is None:
            return Answer(401, {**TEXT, "WWW-Authenticate": "Bearer"}, "a token that is still good\\n")
        if request.method == "GET":
            return Answer(200, JSON, json.dumps(items))
        if login != ADMINISTRATOR:
            return Answer(403, TEXT, f"{login} may not do this\\n")
        items.clear()
        return Answer(204)
    return Answer(404, TEXT, "nothing here\\n")
''')

CACHED = ('''def version(data):
    """The ETag of these bytes, with its quotes."""
    return f'"{hashlib.sha256(data).hexdigest()[:20]}"'
''', '''def names(header, tag):
    """Whether the value of If-None-Match (None when there is none) names this version."""
    return header == "*" or tag in re.findall(r'"[^"]*"', header or "")
''', '''def answer(request, path):
    if request.path == "QQscriptQQ":
        return Answer(200, {"Content-Type": "text/javascript; charset=utf-8",
                            "Cache-Control": "public, max-age=31536000, immutable"}, SCRIPT)
    if request.path == "/me":
        return Answer(200, {**HTML, "Cache-Control": "private, no-cache"}, ME)
    if request.path != "/":
        return Answer(404, HTML, "nothing here\\n")
    with lock:
        with open(path, "rb") as file:
            data = file.read()
        tag = version(data)
        if request.method == "PUT":
            wanted = request.headers.get("If-Match")
            if wanted is None:
                return Answer(428, HTML, "which version did you change? (If-Match)\\n")
            if wanted not in (tag, "*"):
                return Answer(412, HTML, "somebody changed the page after you read it\\n")
            with open(path, "wb") as file:
                file.write(request.body)
            return Answer(204, {"ETag": version(request.body)})
    headers = {**HTML, "ETag": tag, "Cache-Control": "no-cache"}
    if names(request.headers.get("If-None-Match"), tag):
        return Answer(304, headers)
    return Answer(200, headers, data)
''')

CORS = ('''def answer(request):
    origin = request.headers.get("Origin")
    headers = {"Vary": "Origin"}                # in every answer: it would be another one for another origin
    if origin in ALLOWED:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
        headers["Access-Control-Expose-Headers"] = "QQexposedQQ"
    if request.method == "OPTIONS":             # the question that the browser asks first
        if origin in ALLOWED:
            headers["Access-Control-Allow-Methods"] = "GET, PUT"
            headers["Access-Control-Allow-Headers"] = "Content-Type, QQtokenQQ"
            headers["Access-Control-Max-Age"] = "600"
        return Answer(204, headers)
    reply = api(request)
    reply.headers += headers.items()
    return reply
''',)

HARVEST = ('''def following(url, link):
    """The address of the page after url; link: the value of its header Link, None when there is none."""
    for address, relation in re.findall(r'<([^>]*)>\\s*;\\s*rel="?([^",;]*)', link or ""):
        if relation == "next":
            return urljoin(url, address)
    return None
''', '''def get(url):
    """One page: its JSON object and its header Link.  Raises Stop."""
    for number in range(TRIES):
        if number:
            time.sleep(delay)
        delay = DELAY * 2 ** number             # before the next request
        try:
            with urllib.request.urlopen(url, timeout=SILENCE) as reply:
                return json.loads(reply.read()), reply.headers.get("Link")
        except urllib.error.HTTPError as error:
            problem = error
            if error.code == 429:
                delay = float(error.headers.get("Retry-After") or delay)
            elif error.code < 500:
                raise Stop(4, f"{url}: {error}")
        except (OSError, http.client.HTTPException) as error:   # no server, silence, or an answer that is cut
            problem = error
    raise Stop(3, f"{url}: {problem}, after {TRIES} requests")
''')

ORDER = ('''def main(url, item):
    key = str(uuid.uuid4())                     # once per run, before the first request
    request = urllib.request.Request(url, json.dumps({"item": item}).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Idempotency-Key": key})
    for number in range(TRIES):
        if number:
            time.sleep(DELAY * 2 ** (number - 1))
        try:
            with urllib.request.urlopen(request, timeout=SILENCE) as reply:
                print(json.loads(reply.read())["number"])
                return 0
        except urllib.error.HTTPError as error:
            problem = error
            if error.code < 500:
                print(f"{url}: {error}", file=sys.stderr)
                return 4
        except (OSError, http.client.HTTPException) as error:
            problem = error
    print(f"{url}: {problem}, after {TRIES} requests", file=sys.stderr)
    return 3
''',)

WS = ('''def accept(key):
    """The value of Sec-WebSocket-Accept for this Sec-WebSocket-Key."""
    return base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
''', '''def read_frame(connection):
    """The next frame: its kind and its content, unmasked."""
    head = connection.read(2)
    if len(head) < 2:
        return CLOSE, b""                       # the client left without a word
    kind, size = head[0] & 0x0F, head[1] & 0x7F
    if size == 126:
        size = int.from_bytes(connection.read(2), "big")
    mask = connection.read(4)                   # a client always masks
    data = connection.read(size)
    return kind, bytes(byte ^ mask[place % 4] for place, byte in enumerate(data))
''', '''def write_frame(connection, kind, data):
    size = bytes([len(data)]) if len(data) < 126 else bytes([126]) + len(data).to_bytes(2, "big")
    connection.write(bytes([0x80 | kind]) + size + data)
''', '''def chat(connection):
    """The conversation, once the connection is open; the connection is closed when this function returns."""
    while True:
        kind, data = read_frame(connection)
        if kind == TEXT:
            write_frame(connection, TEXT, f"QQws_wordQQ {data.decode()[::-1]}".encode())
        elif kind == PING:
            write_frame(connection, PONG, data)
        elif kind == CLOSE:
            write_frame(connection, CLOSE, data)
            return
''', '''def answer(request):
    key = request.headers.get("Sec-WebSocket-Key")
    if request.path != "/chat" or (request.headers.get("Upgrade") or "").lower() != "websocket" or not key:
        return Answer(426, {"Upgrade": "websocket", "Connection": "Upgrade"}, "only WebSocket here\\n")
    return Answer(101, {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Accept": accept(key)}, chat)
''')

RANGES = ('''def place(header, size):
    """The first and the last byte asked for, None to send the whole file.  Raises IndexError after the end."""
    found = re.fullmatch(r"bytes=(\\d*)-(\\d*)", header or "")
    if not found or found[0] == "bytes=-":
        return None
    first, last = found.groups()
    if first and last and int(last) < int(first):
        return None                             # this is no range
    if not first:                               # the last N bytes
        first, last = size - min(size, int(last)), size
    if int(first) >= size:
        raise IndexError(first)
    return int(first), min(int(last or size), size - 1)
''', '''def answer(request):
    size = len(CONTENT)
    headers = {"Content-Type": "text/plain", "ETag": TAG, "Accept-Ranges": "bytes"}
    if request.path != "/file":
        return Answer(404, {"Content-Type": "text/plain"}, "nothing here\\n")
    if request.headers.get("If-Range") not in (None, TAG):
        return Answer(200, headers, CONTENT)
    try:
        found = place(request.headers.get("Range"), size)
    except IndexError:
        return Answer(416, {"Content-Range": f"bytes */{size}"})
    if found is None:
        return Answer(200, headers, CONTENT)
    first, last = found
    return Answer(206, {**headers, "Content-Range": f"bytes {first}-{last}/{size}"}, CONTENT[first:last + 1])
''')

EVENTS = ('''def event(number, text):
    """The lines of one event."""
    return f"id: {number}\\n" + "".join(f"data: {line}\\n" for line in text.split("\\n")) + "\\n"
''', '''def stream(last):
    """A generator: yields the events after the number last, waits for the next ones, and never ends."""
    while True:
        with changed:
            changed.wait_for(lambda: len(news) > last)
            text = news[last]
        last += 1
        yield event(last, text)
''', '''def answer(request):
    if request.path == "/publish" and request.method == "POST":
        with changed:
            news.append(request.body.decode())
            changed.notify_all()
        return Answer(204)
    if request.path == "/news":
        last = int(request.headers.get("Last-Event-ID") or 0)
        return Answer(200, {"Content-Type": "text/event-stream", "Cache-Control": "no-store"}, stream(last))
    return Answer(404, {"Content-Type": "text/plain"}, "nothing here\\n")
''')

SPEAK = ('''def wishes(header):
    """What an Accept-... header asks for, the best first: [(name in lower case, q), ...]."""
    found = []
    for part in (header or "").split(","):
        name, _, quality = part.partition(";")
        quality = quality.strip().removeprefix("q=")
        found.append((name.strip().lower(), float(quality or 1)))
    return sorted(found, key=lambda wish: -wish[1])     # sorted() keeps the order of those that are equal
''', '''def language(header):
    """The language to answer in."""
    for name, quality in wishes(header):
        if quality and name.partition("-")[0] in TEXTS:
            return name.partition("-")[0]
    return next(iter(TEXTS))
''', '''def answer(request):
    chosen = language(request.headers.get("Accept-Language"))
    body = TEXTS[chosen].encode()
    headers = {"Content-Type": "text/plain; charset=utf-8", "Content-Language": chosen,
               "Vary": "Accept-Language, Accept-Encoding"}
    if any(name == "gzip" and quality for name, quality in wishes(request.headers.get("Accept-Encoding"))):
        body = gzip.compress(body)
        headers["Content-Encoding"] = "gzip"
    return Answer(200, headers, body)
''')

SOLUTIONS = {
    "sync.sh": _script("sync.sh", SYNC), "fresh.sh": _script("fresh.sh", FRESH),
    **{name: _solution(name, *functions) for name, functions in (
        ("members.py", MEMBERS), ("gate.py", GATE), ("cached.py", CACHED), ("cors.py", CORS), ("harvest.py", HARVEST),
        ("order.py", ORDER), ("ws.py", WS), ("ranges.py", RANGES), ("events.py", EVENTS), ("speak.py", SPEAK))},
}
PARTS = {"part2": ("sync.sh",), "part3": ("members.py", "gate.py"), "part4": ("fresh.sh", "cached.py"),
         "part5": ("cors.py",), "part6": ("harvest.py", "order.py"), "bonus_ws": ("ws.py",),
         "bonus_ranges": ("ranges.py",), "bonus_events": ("events.py",), "bonus_speak": ("speak.py",)}

# -- the programs to repair: right, then the changes that make each fault ------------------------------------------

REPAIRED = {
    "guestbook": '''#!/usr/bin/env python3
"""guestbook.py PORT: a guest book.  A form to sign it, and beside each message something to delete it."""
import html
import http.server
import sys
from urllib.parse import parse_qs, urlsplit

messages = []


def page():
    lines = ""
    for number, text in enumerate(messages):
        delete = f'<form method="post" action="/delete"><button name="number" value="{number}">delete</button></form>'
        lines += f"<li>{html.escape(text)} {delete}</li>\\n"
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Guest book</title></head><body>
<form method="post" action="/sign"><input name="text"> <button>sign</button></form>
<ul>
{lines}</ul>
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.show()

    def do_POST(self):
        fields = parse_qs(self.rfile.read(int(self.headers["Content-Length"] or 0)).decode())
        if self.path == "/sign":
            messages.append(fields["text"][0])
        elif self.path == "/delete":
            messages.pop(int(fields["number"][0]))
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def show(self):
        text = page()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(text.encode())))
        self.end_headers()
        self.wfile.write(text.encode())


def main(port):
    http.server.ThreadingHTTPServer(("", int(port)), Handler).serve_forever()
''' + _MAIN,
    "files": '''#!/usr/bin/env python3
"""files.py PORT DIRECTORY: the files of a directory (without its sub-directories)."""
import http.server
import os
import sys
from urllib.parse import unquote, urlsplit

TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
         ".txt": "text/plain; charset=utf-8", ".png": "image/png"}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    directory = "."

    def do_GET(self):
        self.wfile.write(self.start())

    def do_HEAD(self):
        self.start()

    def start(self):
        """Sends the status and the headers; returns the body."""
        name = os.path.basename(unquote(urlsplit(self.path).path)) or "index.html"
        path = os.path.join(self.directory, name)
        if os.path.isfile(path):
            status, kind = 200, TYPES.get(os.path.splitext(name)[1], "application/octet-stream")
            with open(path, "rb") as file:
                body = file.read()
        else:
            status, kind, body = 404, TYPES[".txt"], f"There is no {name} here.\\n".encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        return body


def main(port, directory):
    Handler.directory = directory
    http.server.ThreadingHTTPServer(("", int(port)), Handler).serve_forever()
''' + _MAIN,
    "notify": '''#!/usr/bin/env python3
"""notify.py URL TEXT: sends a message to a service, prints what it answers.  Status 1 when the message is not taken."""
import http.client
import json
import sys
from urllib.parse import urljoin, urlsplit


def send(url, data):
    """POST, wherever the service has moved to: the answer and its body."""
    method, headers = "POST", {"Content-Type": "application/json"}
    for _ in range(5):
        place = urlsplit(url)
        connection = http.client.HTTPConnection(place.netloc, timeout=3)
        connection.request(method, place.path, data, headers)
        reply = connection.getresponse()
        body = reply.read()
        if reply.status not in (301, 302, 303, 307, 308):
            break
        url = urljoin(url, reply.headers["Location"])
        if reply.status in (301, 302, 303):
            method, data, headers = "GET", None, {}
    return reply, body


def main(url, text):
    reply, body = send(url, json.dumps({"text": text}))
    message = body.decode(reply.headers.get_content_charset("utf-8"))
    if reply.status >= 400:
        print(f"not taken: {reply.status} {message}", file=sys.stderr)
        return 1
    print(message)
    return 0
''' + _MAIN,
}
FAULTS = {                                      # {program: {fault: ((right text, wrong text), ...)}}
    "guestbook": {
        "twice": (('''        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Content-Length", "0")
        self.end_headers()
''', '''        self.show()
'''),),
        "robot": (('<form method="post" action="/delete"><button name="number" value="{number}">delete</button></form>',
                   '<a href="/delete?number={number}">delete</a>'),
                  ('''    def do_GET(self):
''', '''    def do_GET(self):
        address = urlsplit(self.path)
        if address.path == "/delete":
            messages.pop(int(parse_qs(address.query)["number"][0]))
''')),
        "length": (("str(len(text.encode()))", "str(len(text))"),)},
    "files": {
        "soft": (("status, kind, body = 404,", "status, kind, body = 200,"),),
        "type": (('TYPES.get(os.path.splitext(name)[1], "application/octet-stream")', 'TYPES[".html"]'),),
        "head": (('''    def do_HEAD(self):
        self.start()
''', '''    def do_HEAD(self):
        self.do_GET()
'''),)},
    "notify": {
        "method": (('''        if reply.status in (301, 302, 303):
            method, data, headers = "GET", None, {}
''', '''        method, data, headers = "GET", None, {}
'''),),
        "charset": (('body.decode(reply.headers.get_content_charset("utf-8"))', 'body.decode(errors="replace")'),),
        "status": (('''    if reply.status >= 400:
        print(f"not taken: {reply.status} {message}", file=sys.stderr)
        return 1
''', ""),)},
}


def broken(program: str, fault: str) -> str:
    """A program to repair, with one of its faults."""
    source = REPAIRED[program]
    for right, wrong in FAULTS[program][fault]:
        if source.count(right) != 1:
            raise ValueError(f"{program}: {right!r} is there {source.count(right)} times")
        source = source.replace(right, wrong)
    return source


# a page to try cors.py and ws.py from a browser: it is served by  python3 -m http.server 8000 -d pages
PAGE = '''<!doctype html>
<html><head><meta charset="utf-8"><title>Try</title>
<style>body { font-family: sans-serif; margin: 2em } input { width: 22em } pre { background: #eee }</style>
</head><body>
<h1>A page of <span id="origin"></span></h1>
<p>Server: <input id="server"></p>
<p>cors.py:
<button onclick="call('GET', '/stock')">GET /stock</button>
<button onclick="call('GET', '/stock/none')">GET /stock/none</button>
<button onclick="call('PUT', '/stock/QQitemQQ', '{&quot;left&quot;: 41}')">PUT /stock/QQitemQQ</button>
<button onclick="call('DELETE', '/stock/QQitemQQ')">DELETE /stock/QQitemQQ</button>
<button onclick="call('GET', '/me')">GET /me</button>
<label><input type="checkbox" id="cookies" style="width: auto"> with the cookies</label></p>
<p>ws.py: <button onclick="chat()">open /chat, say "hello"</button></p>
<pre id="log"></pre>
<script>
const at = id => document.getElementById(id)
const tell = text => { at("log").textContent += text + "\\n" }
at("origin").textContent = location.origin
at("server").value = "http://" + location.hostname + ":9000"
// a cookie of this host, for every port of it: what GET /me shows
document.cookie = "visitor=Zoe; SameSite=Lax"

async function call(method, path, body) {
  const options = { method, body, headers: {}, credentials: at("cookies").checked ? "include" : "omit" }
  if (body) {
    options.headers = { "Content-Type": "application/json", "QQtokenQQ": "a1" }
  }
  try {
    const reply = await fetch(at("server").value + path, options)
    const total = reply.headers.get("QQexposedQQ")
    tell(`${method} ${path}: ${reply.status} ${(await reply.text()).trim()}  QQexposedQQ: ${total}`)
  } catch (error) {
    tell(`${method} ${path}: ${error}  (the console of the browser, F12, says why)`)
  }
}

function chat() {
  const socket = new WebSocket(at("server").value.replace("http", "ws") + "/chat")
  socket.onopen = () => { tell("open"); socket.send("hello") }
  socket.onmessage = event => { tell("received: " + event.data); socket.close() }
  socket.onclose = event => tell(`closed, code ${event.code}`)
}
</script></body></html>
'''

EXAMPLE = "GET / HTTP/1.1\r\nHost: www.QQdomainQQ\r\nConnection: close\r\n\r\n"


def requests(plan: dict) -> dict:
    """The solutions of part 1: ``{file: the request}``."""
    host, two = f"Host: www.{plan['domain']}", plan["two"]
    form = urlencode(plan["form"]["fields"])
    lines = {
        "page.http": [f"GET {plan['page']['path']}?{urlencode(plan['page']['fields'])} HTTP/1.1", host,
                      "Connection: close", "", ""],
        "form.http": [f"POST {plan['form']['path']} HTTP/1.1", host, "Content-Type: application/x-www-form-urlencoded",
                      f"Content-Length: {len(form)}", "Connection: close", "", form],
        "two.http": [f"HEAD {two['head']} HTTP/1.1", host, "", f"GET {two['get']} HTTP/1.1", host, "Connection: close",
                     "", ""],
    }
    return {name: "\r\n".join(text) for name, text in lines.items()}


def _table(values: dict) -> str:
    """A dictionary as Python writes it, one key per line, for the body of a program."""
    return "{" + ",\n    ".join(f'"{key}": {value}' for key, value in values.items()) + "}"


def words(plan: dict) -> dict:
    """What the marks of the programs and of the texts stand for in this project."""
    text = lambda value: json.dumps(value, ensure_ascii=False)  # noqa: E731
    members, gate, cors, speak = (plan[key] for key in ("members", "gate", "cors", "speak"))
    return {
        "domain": plan["domain"], "name": plan["theme"]["name"],
        "cookie": members["cookie"], "life": members["life"],
        "members": _table({login: f"({text(password)}, {text(name)})"
                           for login, password, name in members["accounts"]}),
        "passwords": _table({login: text(password) for login, password in gate["accounts"]}),
        "administrator": gate["accounts"][2][0], "report": gate["report"], "realm": gate["realm"],
        "gate_life": gate["life"], "goods": text(plan["harvest"]["items"]),
        "script": plan["cached"]["script"], "allowed_first": cors["allowed"][0], "allowed_second": cors["allowed"][1],
        "token": cors["token"], "exposed": cors["exposed"], "item": cors["item"], "left": cors["stock"][cors["item"]],
        "stock": text(cors["stock"]),
        "tries": plan["harvest"]["tries"], "delay": webprog.FIRST_DELAY, "ws_word": plan["ws"]["word"],
        "range_tag": f"v{plan['seed'] % 997}", "second": speak["languages"][1], "third": speak["languages"][2],
        "texts": _table({language: text(speak["texts"][language] + "\n") for language in speak["languages"]}),
    }


def fill(plan: dict, text: str) -> str:
    """A program, or a piece of one, with the words of the project."""
    known = words(plan)
    return re.sub(r"QQ([a-z_]+?)QQ", lambda found: str(known[found[1]]), text)


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Data(Data0):
    network: str = ""
    addresses: dict = field(default_factory=dict)       # {machine: address}
    plan: dict = field(default_factory=dict)            # the sites, the accounts, the names, the faults (make_plan)

    @classmethod
    def generate(cls):
        network = random_ipv4networks(24, from_private_network=True)[0]
        data = cls(network=str(network))
        data.addresses = {m: str(a.ip) for m, a in zip(MACHINES, random_ipv4s(network, len(MACHINES)))}
        data.plan = webprog.make_plan(data.addresses["judge"])
        return data

    @property
    def domain(self) -> str:
        return self.plan["domain"]

    @property
    def collection(self) -> str:
        """The address of the API of part 2."""
        return f"http://api.{self.domain}/{self.plan['theme']['name']}"

    @property
    def depot(self) -> str:
        """The address of the second collection, for sync.sh."""
        return f"http://depot.{self.domain}/{self.plan['theme']['name']}"

    @property
    def pages(self) -> list:
        """The names under which ``dev`` serves the page of part 5: two that are allowed, one that is not."""
        return [origin.removeprefix("http://").partition(":")[0]
                for origin in (*self.plan["cors"]["allowed"], self.plan["cors"]["other"])]


def given_programs(d: Data) -> dict:
    """``{path under DIRECTORY: text}``: the programs that the students find on ``dev``."""
    return {**{name: fill(d.plan, text) for name, text in SKELETONS.items()}, "web.py": webprog.source(WEB_SOURCE),
            **{f"repair/{name}.py": broken(name, d.plan["repair"][name]) for name in REPAIRED}}


def given_files(d: Data) -> dict:
    """``{path under DIRECTORY: content}``: the other files."""
    files = webprog.www_files(d.plan)
    return {"raw/example.http": fill(d.plan, EXAMPLE), "pages/index.html": fill(d.plan, PAGE),
            "wanted.json": webprog.wanted_list(d.plan), "page.html": "<!doctype html>\n<p>version 0</p>\n",
            **{f"samples/{name}": data for name, data in files.items()}}


def api_lines(d: Data) -> list:
    """The four commands that do the work of part 2 by hand; ``$url`` is the address of the collection."""
    api, text = d.plan["api"], lambda value: json.dumps(value, ensure_ascii=False)
    return [f"curl -sS --json '{text(api['create'])}' $url",
            f"curl -sS -X PUT --json '{text(api['put'][1])}' $url/{api['put'][0]}",
            f"curl -sS -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{text(api['patch'][1])}' "
            f"$url/{api['patch'][0]}",
            f"curl -sS -X DELETE $url/{api['delete']}"]


def trail_lines(d: Data) -> list:
    """The requests of the trail of part 1."""
    trail, www = d.plan["trail"], f"http://www.{d.domain}"
    return [f"curl -i {www}{trail['start']}", f"curl -i {www}{trail['door']}",
            f"curl -i --json '{{}}' {www}{trail['door']}", f"curl -i {www}{trail['room']}",
            f"curl -i -H 'Accept: {trail['type']}' {www}{trail['room']}"]


def _code(text: str, language: str = "") -> str:
    """A block of code, outside the texts to translate; the indentation of its first line is kept."""
    body = text.strip("\n")
    return no_tr(f"\n```{language}\n{body}\n```\n")


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "dev": {"image": BASE, "color": "lightblue", "weight": 4, "bridged": True, "x11_host": True},
        "site": {"image": BASE, "color": "lightyellow", "weight": 7, "allow_connection": False},
        "judge": {"image": BASE, "hidden": True, "allow_connection": False, "weight": 34},  # 133 MiB in an evaluation
    }
    _network_specs = {"lan": {"mode": "switch", "color": "lightyellow"}}
    _topology = {"lan": {m: 0 for m in MACHINES}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = self._informations()

    # -- the course ----------------------------------------------------------------------------

    def _informations(self):
        return (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("A request and its answer"), tag="message")
            + tr("""
The browser, or any other **client**, opens a TCP connection to the **server** and writes a request. The server writes
one answer. Both are texts of the same shape: a first line, headers, an empty line, and sometimes a body.

```
GET /books?sort=title HTTP/1.1            the request line: method, target, version
Host: www.example.org                     the headers, one per line
Accept: text/html
                                          an empty line: the headers are over
```

```
HTTP/1.1 200 OK                           the status line: version, status, a word for people
Content-Type: text/html; charset=utf-8
Content-Length: 35

<!doctype html><title>Books</title>       the body
```

- Every line of the head ends with the two characters **CR LF** (`\\r\\n`), the empty line too. A text file of Linux
  ends its lines with LF alone.
- A header is `Name: value`, without a space before the colon. The case of the name does not matter.
- `Host` is compulsory: one address often carries many sites, and this header says which one is wanted.
- Nothing links two requests: the server forgets the first one before it reads the second. Everything that looks like a
  memory (a basket, a member who is signed in) is built with headers.

HTTP/2 and HTTP/3 carry the same methods, headers and statuses in a binary form; what this course says holds for them.

**By hand.** `nc` opens a TCP connection and sends what it reads. Two ways to write the right ends of lines:

```bash
printf 'GET / HTTP/1.1\\r\\nHost: www.example.org\\r\\nConnection: close\\r\\n\\r\\n' | nc www.example.org 80
sed 's/$/\\r/' typed.txt > request.http ; nc www.example.org 80 < request.http
```

`cat -A request.http` shows them: each line of the head must end with `^M$`. (`sed` adds one CR at the end of every
line, each time it runs: once is enough, and not in a body.)
""")
            + info_subtitle(tr("The methods"), tag="methods")
            + tr("""
The method says what the client wants done with the thing at this address.

| method | meaning | safe | idempotent |
|---|---|---|---|
| `GET` | give it to me | yes | yes |
| `HEAD` | the same answer as `GET`, without its body | yes | yes |
| `OPTIONS` | what may I do here? | yes | yes |
| `PUT` | here is the new content, whole | no | yes |
| `DELETE` | remove it | no | yes |
| `PATCH` | change this in it | no | no |
| `POST` | do something with this body: a form, a new object, an order | no | no |

- **Safe**: the request changes nothing. Robots, prefetching browsers and mail filters send `GET` requests that nobody
  asked for, to every link they see. Something that a `GET` deletes will be deleted.
- **Idempotent**: doing it twice gives the same state as doing it once. When an answer is lost, such a request can be
  sent again without a thought.
""")
            + info_subtitle(tr("The statuses"), tag="status")
            + tr("""
Three digits, and the first one says who must do something: `2..` it is done, `3..` look elsewhere, `4..` the request is
wrong, `5..` the server failed. The refusals are precise, and often a header says what to do next.

| status | meaning | goes with |
|---|---|---|
| 200 OK | here it is | |
| 201 Created | a new object exists | `Location`: its address |
| 204 No Content | done, nothing to show | never a body |
| 301, 308 | moved for good | `Location` |
| 302, 307 | elsewhere for the moment | `Location` |
| 303 See Other | done; now go and see this page | `Location` |
| 304 Not Modified | what you have is still good | never a body |
| 400 Bad Request | I cannot even read this | |
| 401 Unauthorized | who are you? | `WWW-Authenticate` |
| 403 Forbidden | I know who you are, and the answer is no | |
| 404 Not Found | nothing at this address | |
| 405 Method Not Allowed | not with this method | `Allow`: the ones that work |
| 406 Not Acceptable | not in one of the forms that you accept (`Accept`) | |
| 412 Precondition Failed | the condition of your request is false | |
| 415 Unsupported Media Type | I do not read this kind of body | sometimes `Accept`: the ones I read |
| 422 Unprocessable Content | I can read it, but it makes no sense | |
| 428 Precondition Required | say on which version you worked | |
| 429 Too Many Requests | slow down | `Retry-After` |
| 500 Internal Server Error | my program failed | |
| 503 Service Unavailable | not now | sometimes `Retry-After` |

A program reads the status, never the sentence. A page that says "Sorry, not found" with the status 200 exists, for
every robot, cache and script.

**Redirections and methods.** After 301, 302 or 303, clients go on with a `GET` without a body (for 301 and 302 the
standard wanted something else, but browsers have always done so). After 307 and 308 they send **the same request**
again: same method, same body.
""")
            + info_subtitle(tr("The body and what describes it"), tag="body")
            + tr("""
The body is a sequence of bytes. The headers say what these bytes are and how many there are.

- **`Content-Type`**: `text/html; charset=utf-8`, `text/css`, `image/png`, `application/json`... The browser believes
  this header, not the end of the file name: a page sent as `text/plain` is shown as source code, and a style sheet
  that is not `text/css` is ignored. For a text, `charset` tells how the characters were turned into bytes: `é` is one
  byte in ISO 8859-1 and two in UTF-8.
- **`Content-Length`**: the size **in bytes**, not in characters:

```
$ printf %s 'déjà' | wc -c
6
$ printf %s 'déjà' | wc -m
4
```

- **`Transfer-Encoding: chunked`** replaces it when the size is not known at the start: the body comes in pieces, each
  one after its own size.

A size that is too small cuts the body, and what is left over is read as the beginning of the next message. A size that
is too large makes the other side wait for bytes that never come.

The answers to a `HEAD`, and the statuses 204 and 304, **never have a body**, even when `Content-Length` says how
large it would be: the client does not read one, and takes whatever comes for the next answer.
""")
            + info_subtitle(tr("One connection, several requests"), tag="connection")
            + tr("""
Opening a connection takes time, so HTTP/1.1 keeps it: after an answer, the next request goes through the same one. The
client can even send several requests at once; the answers come in the same order. This works only because each side
knows exactly where a message ends.

The header `Connection: close` says "this is my last request" (or "my last answer"): the server closes after it.

By hand, this is the difference between an `nc` that ends at once and one that seems to hang: without
`Connection: close`, the server waits politely for your next request.
""")
            + info_subtitle(tr("Addresses and forms"), tag="forms")
            + tr("""
```
http://www.example.org:8080/books/12?lang=en&page=2#notes
       host            port path     query          fragment: for the browser, never sent
```

An address holds ASCII only, and some characters have a role in it (`/ ? & = # % +` and the space). Everything else is
**percent-encoded**: each byte of the character in UTF-8 becomes `%` and two hexadecimal digits, `é` → `%C3%A9`,
`&` → `%26`, `%` → `%25`.

An HTML form sends its fields as `name=value`, joined with `&`, with one more rule: a space becomes `+`, and therefore a
real `+` becomes `%2B`.

| form | where the fields go |
|---|---|
| `method="get"` | after the `?` of the address: a search, a page that can be bookmarked |
| `method="post"` | in the body, with `Content-Type: application/x-www-form-urlencoded` |

```
$ python3 -c 'import sys, urllib.parse as u; print(u.quote_plus(sys.argv[1]))' 'déjà vu & co'
d%C3%A9j%C3%A0+vu+%26+co
```

`curl` does it too: `--data-urlencode 'title=déjà vu & co'`, once per field; with `-G` the fields go into the address.

**After a form.** When a page is the answer to a `POST`, reloading this page sends the `POST` again: a second message, a
second order. So a server does the work, then answers **303** with the address of a page to look at. The browser fetches
it with `GET`, and reloading is harmless.
""")
            + info_subtitle(tr("An API, curl and jq"), tag="api")
            + tr("""
An API is a site for programs: the same HTTP, with JSON in place of pages. The usual shape is a **collection** and its
objects:

| request | effect |
|---|---|
| `GET /books` | the list; often with filters, `/books?lang=en` |
| `POST /books` | a new book: the server chooses its address and gives it in `Location` |
| `GET /books/12` | one book |
| `PUT /books/12` | replaces it by the body: **a field that you leave out is gone** |
| `PATCH /books/12` | changes some fields |
| `DELETE /books/12` | removes it |

The body of a `PATCH` may have several forms. With the type `application/merge-patch+json` it holds the fields to
change, and `null` removes a field.

JSON has types: `12` is a number, `"12"` a text. The order of the fields of an object means nothing.

**`curl`**:

| option | effect |
|---|---|
| `-v`, `-i` | shows the whole exchange (`>` sent, `<` received); the headers of the answer before its body |
| `-X PUT`, `-H 'Name: value'` | the method, one header |
| `--json TEXT` | sends JSON: `POST`, with the right `Content-Type` and `Accept` |
| `-d TEXT`, `--data-binary @file` | sends a body, by default as a form; the content of a file (`@-`: standard input) |
| `-o FILE`, `-w '%{http_code}'` | where the body goes; prints the status at the end |
| `-L` | follows the redirections |
| `-sS` | no progress bar, but still the errors |
| `-f` | a status 4xx or 5xx is an error: no body, exit status 22 |

**Without `-f`, `curl` ends with 0 after a 404 or a 500**: it got an answer. In a script this is seldom what you want.

**`jq`** reads and writes JSON:

```bash
jq '.[0].title' books.json                                 # one field; -r: without the quotes
jq '.[] | select(.pages > 300)' books.json                 # one object after the other
jq 'map({(.id): .title}) | add' books.json                 # [{"id": "a", ...}] becomes {"a": title, ...}
jq --arg id a7 '.[] | select(.id == $id)' books.json       # a variable of the shell, as a text
jq -n --argjson one '{"a": 1}' '$one | keys, del(.a)'      # a variable that holds JSON; keys: the names, sorted
```

`==` compares whole objects, whatever the order of their fields. Never build JSON by gluing texts: one quote in a title,
and it is broken.

**A script that notices errors** begins with `set -euo pipefail`: it stops at the first command that fails, at a
variable that does not exist, and when any command of a pipe fails.
""")
            + info_subtitle(tr("Cookies and sessions"), tag="cookies")
            + tr("""
A cookie is a small text that a server gives to a browser and that the browser brings back with each later request:

```
Set-Cookie: id=x7Kq...; Path=/; Max-Age=600; HttpOnly; SameSite=Lax         in an answer
Cookie: id=x7Kq...                                                          in the requests that follow
```

| attribute | meaning |
|---|---|
| `Path=/` | for which addresses. Without it: those beside the page that set the cookie, `/shop/login` → `/shop` |
| `Max-Age=600` | its life in seconds. Without it: until the browser is closed. 0: forget it now |
| `HttpOnly` | the scripts of the pages cannot read it: a script injected in a page cannot steal it |
| `Secure` | only over HTTPS. On a real site, always |
| `SameSite=Lax` | not sent with a `POST` that comes from another site, but sent when the visitor follows a link |
| `SameSite=Strict` | never sent with a request that comes from another site |
| `SameSite=None` | always sent; `Secure` is then compulsory |

To remove a cookie, send it again with the **same name and the same `Path`**, and `Max-Age=0`.

**A session.** At the sign-in the server draws a long random name, remembers whose it is, and puts only this name in the
cookie:

```python
name = secrets.token_urlsafe(32)        # 256 bits; not random.random(), a counter or the time
```

- The cookie comes from the browser: its owner can write anything in it. `user=anna` proves nothing.
- Who knows the name of the session **is** the member. It must not be guessed, and it does not tell who the member is.
- Signing out must close the session **on the server**. To remove the cookie of one browser does nothing against a copy.
- One member may have several sessions, one per device.

With `curl`: `-c jar` writes the cookies in a file, `-b jar` sends them.
""")
            + info_subtitle(tr("Who is asking: Basic and tokens"), tag="auth")
            + tr("""
A program has no sign-in page. It shows who it is in each request, in the header `Authorization`, which begins with the
name of a scheme:

```
Authorization: Basic YW5uYTpvcGVuOnNlc2FtZQ==
Authorization: Bearer 3nQx0vJt...
```

- **Basic**: `login:password` in base64. This is an encoding, not a cipher: anybody can read it, so HTTPS is
  compulsory. The **first** colon separates; a password may hold others: here `anna` and `open:sesame`. The header may
  hold anything, also something that is not base64.
- **Bearer**: a **token**, a random text that the server gave earlier. It is good for some time, it can be cancelled,
  and the password does not travel with each request. Like a session, the server must remember whose it is and until
  when.

The name of the scheme may be written in any case (`bearer`).

| status | meaning |
|---|---|
| **401** | no proof, or not a good one |
| **403** | the proof is good, but this person may not do that; to show it again is useless |

A 401 must say which proof is wanted, in the header `WWW-Authenticate`: `Basic realm="staff"` (a browser then opens its
password window), or `Bearer`.

`curl -u login:password` sends Basic; `curl --oauth2-bearer TOKEN` or `-H 'Authorization: Bearer TOKEN'` a token.
""")
            + info_subtitle(tr("Caches"), tag="caches")
            + tr("""
Browsers keep the answers they receive, and so do the machines in front of large sites, which serve the same copy to
everybody. The server decides what they may do, with `Cache-Control`:

| value | what a cache may do |
|---|---|
| `max-age=60` | use its copy for 60 seconds **without asking** |
| `no-cache` | keep a copy, but **ask before each use** whether it is still good. (The name is misleading.) |
| `no-store` | keep nothing |
| `private` | only the browser of this person may keep it, not a cache that serves other people |
| `public` | everybody may keep it |
| `immutable` | the content will never change: do not even ask when the page is reloaded |

Without this header, a cache guesses, and pages stay old for no visible reason.

**Asking whether a copy is still good.** Each version of a document has a label, the **ETag**: any text between double
quotes, different as soon as the content is.

```
GET /timetable                             200, ETag: "v7", Cache-Control: no-cache, and the document
GET /timetable                             304, ETag: "v7", and no body: your copy is good
If-None-Match: "v7"
GET /timetable                             200, ETag: "v8" and the new document
If-None-Match: "v7"
```

`If-None-Match` may name several versions, `"v6", "v7"`, or `*` for any. A cache may write `W/"v7"` (a *weak* label):
for this comparison it is the same as `"v7"`.

**The usual recipe.** The page itself: ask each time. Its scripts and images: a name that changes with the content
(`/style.5f2c.css`), kept for a year. A new version of the page names new files, and nobody ever sees an old one.

**The same label protects a change.** Two people read version 7 and both change it: the second one erases the work of
the first. With `If-Match: "v7"` a `PUT` is done only if the document still is version 7; otherwise **412**. A server
that wants this protection from everybody answers **428** when the header is missing.

With `curl`, `--etag-save FILE` writes the ETag of the answer in a file, `--etag-compare FILE` sends it back as
`If-None-Match`; the body of a 304 is empty and `-o` leaves its file as it was. An error page, however, is written like
any other body unless you ask for `-f`; and a download may be cut in the middle (exit status 18). A careful script
downloads **beside** the file, and moves the result when all went well.
""")
            + info_subtitle(tr("Pages of another site: origins and CORS"), tag="cors")
            + tr("""
An **origin** is a scheme, a host and a port. `http://a.example.org`, `https://a.example.org`, `http://b.example.org`
and `http://a.example.org:8080` are four different ones.

The scripts of a page may send requests anywhere, but the browser lets them **read** the answer only when it comes from
the origin of the page. Otherwise any page you open could read your mail: your browser would send your cookies along. To
let others read, the server says so in its answers. This is **CORS**, *cross-origin resource sharing*.

```
GET /prices                                               the browser adds the origin of the page;
Origin: http://a.example.org                              the script cannot change it

HTTP/1.1 200 OK
Access-Control-Allow-Origin: http://a.example.org         this origin may read
```

| header of the answer | meaning |
|---|---|
| `Access-Control-Allow-Origin` | the origin that may read: the one of the request, one only; or `*`, everybody |
| `Access-Control-Allow-Credentials: true` | also when the page sent the cookies. `*` is then refused |
| `Access-Control-Expose-Headers` | the headers that the script may read, beside a few usual ones like `Content-Type` |

**The question before.** For a request that an HTML form could not send, the browser first asks: a method other than
`GET`, `HEAD` and `POST`, a `Content-Type` such as `application/json`, or any header of the page's own.

```
OPTIONS /prices/12
Origin: http://a.example.org
Access-Control-Request-Method: PATCH
Access-Control-Request-Headers: x-reason

HTTP/1.1 204 No Content
Access-Control-Allow-Origin: http://a.example.org
Access-Control-Allow-Methods: GET, PATCH
Access-Control-Allow-Headers: X-Reason
Access-Control-Max-Age: 600                               do not ask again for ten minutes
```

If the answer is not a 2xx, or does not allow the method and every header, the real request is **never sent**. If it is
sent, its answer needs `Access-Control-Allow-Origin` again. The question itself carries no cookie.

**The usual mistakes.**

- Copying the origin of the request into the answer without looking at it: every site of the world is allowed.
- Comparing only the beginning or a part: `http://a.example.org.evil.test` begins like the right one, and
  `http://eviltest-a.example.org` ends like it. Compare the whole text with a list.
- Forgetting the errors: the script of the page cannot read a 404 without these headers either, and shows a CORS error
  that hides the real one.
- Forgetting the caches: when the answer depends on a header of the request, it must say so, in **every** answer, with
  `Vary: Origin`. Otherwise a cache gives one site the answer that was made for another.

CORS protects the visitors of a site, in their browsers. It does not protect the API: `curl` does not know it.
""")
            + info_subtitle(tr("A client that copes"), tag="retry")
            + tr("""
Servers are restarted, networks lose answers. A client that never ends, or that asks a tired server ten times per
second, makes things worse. Four questions:

**How long do I wait?** Always give a time-out. Without one, Python waits for ever.

**Can I ask again?** It depends on what went wrong and on the method:

| what happened | ask again? |
|---|---|
| 4xx | no: the same request will be refused again |
| 429, or 503 with `Retry-After` | yes, after the time that this header gives (seconds, or a date) |
| 5xx, no connection, silence, an answer that is cut | yes, if the request is idempotent |

**When?** After a delay that **doubles** each time: 0.2 s, 0.4 s, 0.8 s... A server that comes back must not find all
its clients at the door in the same second; real clients also add a random part. After some tries, give up and say so.

**And a `POST`?** When the answer is lost, nobody knows whether the order was taken: asked again, it might be taken
twice. The client can give its request a name, a random one, drawn once, in a header `Idempotency-Key`. The server
remembers the names it has seen, and gives the first answer again. Many payment APIs work this way.

**In Python**, `urllib.request` raises an exception for everything that is not a good answer:

| exception | meaning |
|---|---|
| `urllib.error.HTTPError` | an answer with the status 4xx or 5xx: `error.code`, `error.headers` |
| `urllib.error.URLError` | no answer: no such name, connection refused |
| `TimeoutError`, `ConnectionError` | silence, or a connection lost while reading |
| `http.client.HTTPException` | what came is not a whole answer, for example `IncompleteRead` |

The first three families are `OSError`; `HTTPError` must be caught before them. **`IncompleteRead` is not an
`OSError`**.

**Lists in pages.** A long list comes in pieces, and each piece says where the next one is:

```
Link: </books?page=1>; rel="first", </books?page=3>; rel="next"
```

There may be several links, and only their `rel` says which is which. The address may be relative:
`urllib.parse.urljoin(address_of_this_page, link)` completes it. Follow the links; do not compute the addresses, the
server may change them.
""")
            + info_subtitle(tr("Looking at an exchange"), tag="look")
            + tr("""
| tool | what it shows |
|---|---|
| `curl -v URL` | your request and the answer |
| `nc -l -p 9000` | what a client sends: point the client at this port, and read. It gets no answer |
| `nc HOST PORT` | what a server really sends, to the byte; `od -c` shows each one |
| `tcpdump -n -A -i any 'tcp port 80'` | the exchanges of two programs that you do not control |
| F12 in Firefox | *Network*: every request of a page, with its headers; *Console*: the reasons of a CORS refusal |

When a program does not work, find first **which side is wrong**: read the request, then the answer. The code comes
after.
""")
            + info_subtitle(tr("Bonus: WebSocket"), tag="ws")
            + tr("""
With HTTP the server speaks only when it is asked. A **WebSocket** starts as an HTTP request, then the same connection
becomes a conversation where both sides speak when they want.

```
GET /game HTTP/1.1                                        HTTP/1.1 101 Switching Protocols
Host: www.example.org                                     Upgrade: websocket
Upgrade: websocket                                        Connection: Upgrade
Connection: Upgrade                                       Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
```

`Sec-WebSocket-Accept` proves that the server understood: the key (the text, as it is) followed by
`258EAFA5-E914-47DA-95CA-C5AB0DC85B11`, then the SHA-1 of this, its 20 bytes in base64.

After the empty line come **frames**:

```
byte 1     0x80 + kind      0x80: the message ends with this frame. Kind: 1 text, 8 close, 9 ping, 10 pong
byte 2     0x80 + size      0x80: the content is masked. Size: 0 to 125; 126: the real size is in the next 2 bytes;
                            127: in the next 8 bytes. The first byte is the heaviest one (big endian)
4 bytes    the mask         only if there is one
           the content      byte number i was combined (exclusive or, ^) with byte i % 4 of the mask
```

The text `Hello` from a server: `81 05 48 65 6c 6c 6f`; from a client: `81 85 37 fa 21 3d 7f 9f 4d 51 58`.

- A client **always** masks, a server **never** does. The other side must close the connection otherwise; some browsers
  let it pass.
- To a *ping*, a *pong* with the same content. To a *close*, a *close*; then the server ends the connection.
- In a page: `new WebSocket("ws://www.example.org/game")`. The rules of CORS **do not apply** here: a page of any site
  may open it, and the cookies come along. A server with members must look at the header `Origin` itself.
""")
            + info_subtitle(tr("Bonus: a file in several times"), tag="ranges")
            + tr("""
A download that stops at 90 % should not start again from the beginning, and a video player wants minute 40 only.

```
GET /film                                  206 Partial Content
Range: bytes=1000-1999                     Content-Range: bytes 1000-1999/48000
                                           Content-Length: 1000
```

- The first byte is number 0, and **both ends are included**: `bytes=0-0` is one byte.
- `bytes=1000-`: from there to the end. `bytes=-500`: the last 500. A last number beyond the end means the end.
- A first number beyond the end: **416** with `Content-Range: bytes */48000`, which tells the size.
- A server may always ignore `Range` and send 200 with everything; `Accept-Ranges: bytes` says that it does not.
- **`If-Range: "v7"`**: "this part if the file still is version 7, otherwise the whole new one". Without it, half of the
  old file would be glued to half of the new one.

`curl -r 0-99 URL` asks for a range, `curl -C - -O URL` goes on with a file that was cut.
""")
            + info_subtitle(tr("Bonus: news as they come"), tag="events")
            + tr("""
When only the server has something to say, a WebSocket is too much. With *server-sent events* the answer to a `GET`
simply never ends: its type is `text/event-stream`, and the server adds a few lines each time something happens.

```
id: 41
data: the train leaves at 9:12

id: 42
data: platform 3
data: at the end of the hall

```

- An **empty line** ends each event. Several `data:` lines make one text of several lines.
- In a page, `new EventSource("/trains")` calls a function for each event. For another site, the rules of CORS apply.
- When the connection is lost, the browser comes back by itself after some seconds, with the header
  `Last-Event-ID: 42`. The server sends what came after this number, and nothing is lost.
- Each event must leave at once: no buffer, no compression that waits for more. `curl -N URL` shows them as they come.

In Python, a function with `yield` is a *generator*: it gives one piece, and goes on from there when the next one is
wanted. `threading.Condition` lets it sleep until another thread says that something has changed.
""")
            + info_subtitle(tr("Bonus: one address, several forms"), tag="negotiation")
            + tr("""
The same address may exist in several languages, or compressed. The client says what it prefers, the server chooses and
says what it chose:

| the client | the server |
|---|---|
| `Accept-Language: nl-BE, nl;q=0.9, sv;q=0.5` | `Content-Language: nl` |
| `Accept-Encoding: br, gzip;q=0.8` | `Content-Encoding: gzip` |

- `q` goes from 0 to 1 and says how much the client likes it; 1 when it is not written. **`q=0` means no.** The order of
  the list says nothing, `q` does.
- `nl-BE` is Dutch as in Belgium: a server that has only `nl` gives `nl`.
- `*` stands for everything else.
- Nothing suits? For a language, the usual answer is a default one, not an error.
- A body that is compressed without the client having accepted it cannot be read.
- `Content-Length` is the size of what is sent, thus after the compression.
- The answer depends on headers of the request: `Vary` must name them, or a cache gives a Dutch page to everybody.

`curl --compressed` accepts what it can decompress, and shows the result; `curl -H 'Accept-Encoding: gzip' -i` shows the
headers and, in place of the text, compressed bytes.
""")
        )

    # -- the states ------------------------------------------------------------------------------

    def _start_network(self):
        """The addresses and the names: the sites of ``site``, and ``dev`` under the names of the pages of part 5."""
        d = self.data
        names = (f"{d.addresses['site']} site {' '.join(f'{name}.{d.domain}' for name in SITES)}\n"
                 f"{d.addresses['dev']} dev {' '.join(d.pages)}\n")
        for m in MACHINES:
            self.cmd(m, f"ip addr replace {d.addresses[m]}/24 dev eth0")
            self.file(m, "/etc/hosts", f"127.0.0.1 localhost\n{names}")

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self._start_network()
        for m in ("site", "judge"):
            self.file(m, netprog.PROBE_PATH, webprog.source("netprog_probe.py"), permissions=0o700)
            self.file(m, webprog.PROBE_PATH, webprog.source("webprog_probe.py"), permissions=0o700)
            self.file(m, webprog.PLAN_PATH, webprog.plan_text(d.plan), permissions=0o600)
        self.file("judge", webprog.WEB_PATH, webprog.source(WEB_SOURCE))
        self.cmd("judge", webprog.ACCOUNT_CMD)
        self.cmd("site", webprog.START_SITE_CMD, step=2)

        self.file("dev", webprog.TRY_PATH, webprog.try_server_script(), permissions=0o755)
        folders = " ".join(f"{DIRECTORY}/{name}" for name in ("raw", "repair", "pages", "samples", "given/repair"))
        self.cmd("dev", f"mkdir -p {folders}")
        for path, text in given_programs(d).items():
            for directory in (DIRECTORY, GIVEN):
                self.file("dev", f"{directory}/{path}", text, permissions=0o644 if path == "web.py" else 0o755)
        for path, content in given_files(d).items():
            self.file("dev", f"{DIRECTORY}/{path}", content)

    @sre_state(user_allowed=False)
    def restore(self):
        """The addresses, the names, and the servers of ``site``, which read again what the API held."""
        self._start_network()
        self.cmd("site", webprog.START_SITE_CMD, step=2)

    # one helper per part, used by its solve_ state and by final

    def _programs(self, part):
        for name in PARTS[part]:
            self.file("dev", f"{DIRECTORY}/{name}", fill(self.data.plan, SOLUTIONS[name]), permissions=0o755)

    def _solve_part1(self):
        for name, text in requests(self.data.plan).items():
            self.file("dev", f"{DIRECTORY}/raw/{name}", text)

    def _solve_part2(self):
        """The work by hand from the beginning, whatever was done before, then the script."""
        lines = [f"curl -sSf --retry 5 --retry-connrefused -X POST http://api.{self.data.domain}/reset",
                 *(line.replace("curl -sS ", "curl -sSf -o /dev/null ") for line in api_lines(self.data))]
        self.cmd("dev", f"url={self.data.collection}; " + " && ".join(lines), timeout=30)
        self._programs("part2")

    def _solve_part7(self):
        for name, text in REPAIRED.items():
            self.file("dev", f"{DIRECTORY}/repair/{name}.py", text, permissions=0o755)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the three requests, the words of the trail)",
                                                  fr="Partie 1 : solution (les trois requêtes, les mots de la piste)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the API, sync.sh)",
                                                  fr="Partie 2 : solution (l'API, sync.sh)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False, description=tr("Part 3: solution (members.py, gate.py)",
                                                  fr="Partie 3 : solution (members.py, gate.py)"))
    def solve_part3(self):
        self._programs("part3")

    @sre_state(user_allowed=False, description=tr("Part 4: solution (fresh.sh, cached.py)",
                                                  fr="Partie 4 : solution (fresh.sh, cached.py)"))
    def solve_part4(self):
        self._programs("part4")

    @sre_state(user_allowed=False, description=tr("Part 5: solution (cors.py)", fr="Partie 5 : solution (cors.py)"))
    def solve_part5(self):
        self._programs("part5")

    @sre_state(user_allowed=False, description=tr("Part 6: solution (harvest.py, order.py)",
                                                  fr="Partie 6 : solution (harvest.py, order.py)"))
    def solve_part6(self):
        self._programs("part6")

    @sre_state(user_allowed=False, description=tr("Part 7: solution (the three programs repaired)",
                                                  fr="Partie 7 : solution (les trois programmes réparés)"))
    def solve_part7(self):
        self._solve_part7()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (ws.py)", fr="Bonus : solution (ws.py)"))
    def solve_bonus_ws(self):
        self._programs("bonus_ws")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (ranges.py)", fr="Bonus : solution (ranges.py)"))
    def solve_bonus_ranges(self):
        self._programs("bonus_ranges")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (events.py)", fr="Bonus : solution (events.py)"))
    def solve_bonus_events(self):
        self._programs("bonus_events")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (speak.py)", fr="Bonus : solution (speak.py)"))
    def solve_bonus_speak(self):
        self._programs("bonus_speak")

    @sre_state(user_allowed=False, description=tr("Every part and every bonus.",
                                                  fr="Toutes les parties et tous les bonus."))
    def final(self):
        """Every grade element at its maximum, bonuses included."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part7()
        for part in PARTS:
            if part != "part2":
                self._programs(part)


# ---------------------------------------------------------------------------
# The tickets of part 7
# ---------------------------------------------------------------------------


def ticket(d: Data, program: str):
    """``(what the user of the program says, what a look from outside shows, where the fault is)`` for the fault that
    this project drew."""
    return {
        "guestbook": {
            "twice": lambda: (
                tr("*\"I sign, I reload the page to see whether somebody answered, and my message is there twice. The "
                   "browser even asks me whether it should send the form again. Why should it?\"*"),
                tr("`curl -i -d text=hello localhost:9000/sign` plays a browser that sends the form: look at the "
                   "status of the answer. The page that the visitor sees is the answer to a `POST`; what does the "
                   "browser send when this page is reloaded? The end of section @@ref:forms@@ tells it."),
                tr("The program answers the `POST` with the page itself. A reload repeats the request that gave the "
                   "page, the `POST`. After the work the answer must be 303 with `Location: /`: the browser then "
                   "fetches the page with `GET`, and a reload repeats this `GET`.")),
            "robot": lambda: (
                tr("*\"Every night all the messages disappear. Nobody was there: the log only shows the robot of a "
                   "search engine, which reads the pages and follows the links, as robots do.\"*"),
                tr("`curl -s localhost:9000/` after you have signed: how is a message deleted, with which method? "
                   "Section @@ref:methods@@: what may a robot, or a browser that fetches pages in advance, do without "
                   "asking anybody?"),
                tr("*delete* is a link, thus a `GET`, and a `GET` must change nothing. A robot follows every link. The "
                   "deletion needs a form with `method=\"post\"`, and `do_GET()` must not delete anything any more: "
                   "the old links are still in the lists of the robots.")),
            "length": lambda: (
                tr("*\"All was well until Zoë signed. Since then the end of the page is missing, and with each new "
                   "accent a bit more of it.\"*"),
                tr("Sign with `héhé`, then compare what the server announces, `curl -i localhost:9000/`, with what "
                   "the page weighs: `curl -s localhost:9000/ | tail -3` shows where it stops. Section @@ref:body@@ "
                   "says in what `Content-Length` is counted."),
                tr("`len(text)` counts characters, `Content-Length` counts bytes, and `é` is two of them in UTF-8. "
                   "The client stops reading where it was told to. The length is the one of `text.encode()`.")),
        },
        "files": {
            "soft": lambda: (
                tr("*\"A search engine shows pages of ours that we removed a year ago. Its people say that our server "
                   "still has them. But when I click, I do read 'There is no old.html here'!\"*"),
                tr("Look at what a program sees: `curl -i localhost:9000/old.html`. Section @@ref:status@@ says what a "
                   "robot, a cache or a script reads of an answer."),
                tr("A file that does not exist is answered with the status 200 and a sentence. Only people read "
                   "sentences: the status must be 404.")),
            "type": lambda: (
                tr("*\"The page comes, but without its colours. In my notes all the lines are glued together. And what "
                   "I download from there never opens with the right program.\"*"),
                tr("`curl -I localhost:9000/NAME` for each of the four files, and compare the `Content-Type` with what "
                   "the file is. The console of Firefox (F12) says why the style sheet is refused. Section "
                   "@@ref:body@@."),
                tr("Every file is sent as `text/html`. The browser believes this header, not the name: a style sheet "
                   "of this type is ignored, and a text is read as HTML, where the ends of lines mean nothing. The "
                   "table `TYPES` is there, and must be used.")),
            "head": lambda: (
                tr("*\"Our link checker asks for each file with HEAD, over one connection. The first answer is right, "
                   "from the second one on it says that the server speaks nonsense. With one connection per file it "
                   "works.\"*"),
                tr("Send a `HEAD` by hand and look at **everything** that comes: `printf 'HEAD /notes.txt HTTP/1.1"
                   "\\r\\nHost: dev\\r\\nConnection: close\\r\\n\\r\\n' | nc localhost 9000`. What does section "
                   "@@ref:body@@ say of the answers to a `HEAD`?"),
                tr("The answer to `HEAD` carries the body of the file. The client does not read one, since there must "
                   "be none, and takes these bytes for the beginning of the next answer. `do_HEAD()` must send the "
                   "status and the headers only.")),
        },
        "notify": {
            "method": lambda: (
                tr("*\"They have moved the service to another address. They say that every client follows, and with "
                   "`curl -L` it is true. Our program is refused since that day.\"*"),
                tr("`curl -v -L --json '{\"text\": \"hello\"}'` and the address: look at the status of the first "
                   "answer and at the method of the second request. Then `nc -l -p 9000`, or the message of the "
                   "program, shows what ours sends. The end of section @@ref:status@@ says when the method may "
                   "change."),
                tr("After any redirection the program goes on with a `GET` without a body. This is right for 301, 302 "
                   "and 303. After 307 and 308 the same request must be sent again: same method, same body.")),
            "charset": lambda: (
                tr("*\"The message arrives. But the answer that I read has little black diamonds in place of the "
                   "accents. The people of the service say that it is right on their side.\"*"),
                tr("`curl -i -L --json '{\"text\": \"hello\"}'` and the address: what does the header `Content-Type` "
                   "of the answer say? Section @@ref:body@@: the same letter is not the same bytes everywhere."),
                tr("The program reads the answer as UTF-8 whatever the server says; this one says "
                   "`charset=iso-8859-1`. `reply.headers.get_content_charset(\"utf-8\")` gives the charset that was "
                   "announced, and UTF-8 when there is none.")),
            "status": lambda: (
                tr("*\"Yesterday their server was broken for three hours. Our script calls this program and stops at "
                   "the first error: it never stopped, and three hours of messages are lost.\"*"),
                tr("Send a message to `/hooks/broken` of the same server, which always fails, then `echo $?`. The top "
                   "of the file says what must happen. Who looks at the status of the answer?"),
                tr("The program prints the body and ends with 0, whatever the status. For Python an answer 500 is an "
                   "answer like any other: `http.client` raises nothing. The program must look at `reply.status`.")),
        },
    }[program][d.plan["repair"][program]]()


def repair_lines(d: Data, program: str):
    """The lines to change in a program to repair, with a mark in front of them and some lines around."""
    now, right = broken(program, d.plan["repair"][program]), REPAIRED[program]
    lines = list(difflib.unified_diff(now.splitlines(), right.splitlines(), n=2, lineterm=""))[2:]
    shown = ["..." if line.startswith("@@") else line for line in lines]
    return (tr("\nIn the program, remove the lines marked `-` and add those marked `+`:\n")
            + _code("\n".join(shown[1:]), "diff"))


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


def _norm(value) -> str:
    return str(value or "").strip().lower()


class Grade(Grade0):
    def _elements(self, part, report, elements, bonus=False):
        """The grade elements of a part: ``(name of the verdict, points, description)``."""
        for name, points, description in elements:
            self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part, bonus=bonus,
                                   grade=points * int(getattr(report, name)()), description=description)

    def grade(self):
        d = self.get_data()
        plan, www = d.plan, f"www.{d.domain}"
        self.section_fmt = [("R", 1), ("N", 2)]             # II. for a part with one question, V.1. and V.2. for two

        def solution(name, language="python"):
            """What replaces the unfinished part of a file, with the words of this project."""
            texts = {"sync.sh": (SYNC,), "fresh.sh": (FRESH,), "members.py": MEMBERS, "gate.py": GATE,
                     "cached.py": CACHED, "cors.py": CORS, "harvest.py": HARVEST, "order.py": ORDER, "ws.py": WS,
                     "ranges.py": RANGES, "events.py": EVENTS, "speak.py": SPEAK}[name]
            return _code(fill(plan, "\n\n".join(texts)), language)

        # -- every test first (no short circuit: the commands are the same on every pass) --
        # step 1: the files are read, and what the API holds; step 2: the files are written on judge, and run there
        programs = webprog.programs_archive(self.test("dev", webprog.PROGRAMS_CMD, allow_error=True, timeout=20)[0])
        state = self.test("site", webprog.STATE_CMD, allow_error=True)[0]
        document = ""
        if programs:                            # known from the second pass on: a command registered before would run
            self.test("judge", webprog.install_programs_cmd(programs), step=2, allow_error=True, timeout=20)
            document = self.test("judge", webprog.JUDGE_CMD, step=2, allow_error=True, timeout=JUDGE_TIMEOUT)[0]
        report = webprog.Report(webprog.parse_judge(document), plan, state)

        # -- the session -------------------------------------------------------------------------
        self.question_dummy(
            title=tr("HTTP by hand: this session"),
            hash="c235cffd2c05992d",
            description=tr("""
**The machines** are on one network, `{network}`.

| machine | address | role |
|---|---|---|
| `dev` | {dev} | you work here, in `{directory}`; Firefox is installed |
| `site` | {site} | given, no terminal: the four sites below, and difficult clients for your servers |

| site | content |
|---|---|
| `http://www.{domain}` | the pages of part 1 |
| `http://api.{domain}` | a collection, `/{name}` (part 2) |
| `http://depot.{domain}` | another collection `/{name}`, to try `sync.sh` |
| `http://news.{domain}` | a report, a list, orders, messages (parts 4, 6 and 7) |

**In `{directory}` on `dev`**:

| file | content |
|---|---|
| `raw/` | the requests that you write by hand (part 1), and an example |
| `sync.sh`, `members.py`, `gate.py`, `fresh.sh`, `cached.py` | the programs to complete (parts 2 to 4) |
| `cors.py`, `harvest.py`, `order.py` | the same for the parts 5 and 6 |
| `repair/` | three programs that somebody else wrote, with one fault each (part 7) |
| `ws.py`, `ranges.py`, `events.py`, `speak.py` | the bonuses |
| `web.py` | the small server under your programs; do not change it, the evaluation uses its own copy |
| `wanted.json`, `page.html`, `samples/`, `pages/` | files to try your programs with |
| `given/` | the programs as they were at the start, in case you need one again |

Each program says at its top what it must do, and the evaluation follows this text to the letter. The body stops with
`NotImplementedError`, or with an error message, where your work begins. You may change everything in it, add functions,
use any module of Python; keep the name of the file and its arguments. `nano`, `vim`, `tmux`, `curl` and `jq` are
installed.

**Your servers.** With `web.py` you write one function: it receives a request and returns an `Answer`, a status, headers
and a body. **What you return is what is sent**: only `Date` and `Content-Length` are added. Read the top of `web.py`
first. Errors appear in the terminal of the program.

**How to try one.** Start it in a terminal of `dev`, on any free port, for example `./members.py 9000`, and open a
second terminal: `curl -i localhost:9000/login`, or `firefox-esr http://localhost:9000/login &`. Then ask `site` for
its difficult clients:

```
try-server members 9000
```

It tells what each client sends and receives, and **does not say whether it is right**: compare with the text at the top
of the program. The kinds are `members`, `gate`, `cached`, `cors`, `ws`, `ranges`, `events`, `speak`, `guestbook` and
`files`.

**What the evaluation does.** It copies your files to a machine that you do not see, and runs them there against
clients and servers of its own: a cache, a browser that follows the rules of CORS, a server that is busy or loses its
answers. It looks at what goes over the network, what the programs print and their exit status, never at how they are
written. They run under an account without rights, on other ports, with a time limit. It takes about ten seconds.

The parts are independent: do them in any order; a part done gives all its points.
""").format(network=d.network, directory=DIRECTORY, domain=d.domain, name=plan["theme"]["name"],
            **{m: d.addresses[m] for m in VISIBLE})
            + instructor(tr("""
**For the instructor.** `final` applies every part and every bonus (115 + 18); `solve_part1` to `solve_part7` and the
four `solve_bonus_…` states apply one part each. Every question ends with its solution.

The files run on the hidden machine `judge` ({judge}). `sre cat --tests` on an archive shows the JSON document of facts
that the tool printed there: each answer with its headers, what each program printed and returned, and its last error
messages. The API of part 2 is read on `site`, with the list of the requests that changed something. The names, codes,
accounts, passwords, the cookie, the allowed origins, the delays and the three faults are drawn for each project: the
files of a neighbour do not fit.

The faults of part 7 here: `guestbook.py` *{guestbook}*, `files.py` *{files}*, `notify.py` *{notify}*.
""").format(judge=d.addresses["judge"], **plan["repair"])),
        )

        # -- part 1 ----------------------------------------------------------------------------
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — A request by hand"))
        self.increment_section_counter(0)
        raw, page, form, two, trail = (requests(plan), plan["page"], plan["form"], plan["two"], plan["trail"])

        def fields_table(fields):
            return "\n".join(f"| `{name}` | `{value}` |" for name, value in fields.items())

        self.question_dummy(
            section=self.section(1),
            title=tr("Three requests, byte by byte"),
            hash="7eaccd135394bae5",
            description=tr("""
Sections @@ref:message@@, @@ref:forms@@, @@ref:body@@ and @@ref:connection@@. Look at `raw/example.http` with `cat -A`,
then send it: `nc {www} 80 < raw/example.http`.

Write three files in `raw/`. Each one holds exactly what a browser would send to `{www}`, and you send it with `nc` in
the same way.

**`raw/page.http`**: the page `{page_path}`, with these two fields **in the address**. The connection closes after the
answer.

| field | value |
|---|---|
{page_fields}

**`raw/form.http`**: a form sent with `POST` to `{form_path}`, with these two fields **in the body**. The connection
closes after the answer.

| field | value |
|---|---|
{form_fields}

**`raw/two.http`**: two requests on **one** connection, first only the headers of `{head}`, then the page `{get}`. The
connection closes after the second answer, not before.

`{www}` tells what it understood, or what it could not read. The evaluation reads your files as a strict server does,
byte by byte.
""").format(www=www, page_path=page["path"], page_fields=fields_table(page["fields"]), form_path=form["path"],
            form_fields=fields_table(form["fields"]), head=two["head"], get=two["get"])
            + hint(tr("""
**Hint 1.** Section @@ref:message@@ shows the shape of a request and how to write the ends of lines, section
@@ref:forms@@ how the fields are written, section @@ref:body@@ how a body is counted, section @@ref:methods@@ the method
that asks for the headers alone.
"""))
            + hint(tr("""
**Hint 2.**

- Encode each value **alone**, then put `=` and `&` between them: encoded together, these two signs would disappear.
- The end of the headers is an empty line. A `GET` ends with it: the file ends with two CR LF.
- `Content-Length` counts the body once it is encoded. It is ASCII then: as many bytes as characters.
  `printf %s 'BODY' | wc -c` counts, `echo` would add one.
- The type of the body is compulsory: without it the server does not know that this is a form.
- `sed 's/$/\\r/'` also adds a CR to the last line: write the head and the body of the form separately, for example with
  two `printf` between braces, `{ printf ... ; printf ... ; } > raw/form.http`.
- In `raw/two.http` only the second request asks to close. If `nc` does not end, nobody asked for it.
"""), level=2)
            + hint(tr("""
**Hint 3.** The lines of the three files. Each one ends with CR LF, but for the body of the form; the `HEAD` and each
`GET` have an empty line after their headers, also at the end of the file.
""") + _code("\n".join(f"--- {name}\n{text}" for name, text in raw.items()).replace("\r", "")), level=3)
            + instructor(tr("""
**Solution.** The three files, written by a shell:
""") + _code("\n".join("printf '" + text.replace("%", "%%").replace("\r\n", "\\r\\n") + f"' > raw/{name}"
                       for name, text in raw.items()), "bash") + tr("""
Any other headers are accepted, `%20` as well as `+` for a space, and an end of line after the body. An `&`, a `+` or an
accent that is not encoded changes the value or makes the request unreadable.
""")),
        )
        found = {"word1": trail["words"][0], "word2": trail["words"][1]}
        answers = self.question_form(
            section=self.section(1),
            title=tr("A trail to follow"),
            hash="e5fbc1f0c115ce34",
            description=tr("""
Section @@ref:status@@. Start at `http://{www}{start}`. Every answer refuses, or sends you elsewhere, and says why and
what to do next: in its **status** and in its **headers**. Follow the trail with `curl -i` or `curl -v`, **without
`-L`**, one request at a time. The first word is in a header of the answer that says that something was created; the
second one is at the end.
""").format(www=www, start=trail["start"])
            + hint(tr("""
**Hint 1.** The table of section @@ref:status@@ has a line for each status that you meet, with the header that goes with
it. Section @@ref:api@@ has the options of `curl`.
"""))
            + hint(tr("""
**Hint 2.**

- 302: ask for the address in `Location`; it is relative to the same site.
- 405: `Allow` names the method that works.
- 415: the server does not read this kind of body; `Accept` names the kind it reads. An empty object will do.
- 201: the new object is at the address in `Location`. Read the other headers of this answer too.
- 406: `curl` accepts everything by default, `*/*`; this server wants to hear the exact type, in the header `Accept` of
  your request.
"""), level=2)
            + hint(tr("""
**Hint 3.** The requests, one after the other:
""") + _code("\n".join(trail_lines(d)), "bash"), level=3)
            + instructor(tr("""
**Solution.** 302, 405, 201, 406, 200:
""") + _code("\n".join(trail_lines(d)), "bash") + tr("""
The first word, `{word1}`, is in the header `{header}` of the 201; the second one, `{word2}`, in the body of the last
answer.
""").format(header=trail["header"], **found))
            + tr("""
**The words.**

- the word in the header: @@{word1:[A-Za-z-]*}@@
- the word at the end of the trail: @@{word2:[A-Za-z-]*}@@
""")
            + hint(tr("""
**Hint 1.** The first word is the value of a header whose name begins with `X-`, in the answer 201; the second one comes
after the semicolon, in the body of the only answer 200.
""")),
            cheat_answers={"final": found, "solve_part1": found},
        )
        self._elements(part1, report, (
            ("page", 4, tr("page.http: a request that a strict server reads, with the two fields in the address")),
            ("form", 4, tr("form.http: the two fields in the body, its type, its length in bytes")),
            ("two", 3, tr("two.http: HEAD, then GET, on one connection that closes after the second one")),
        ))
        for name, points, description in (
                ("word1", 2, tr("the word of the header that comes with the 201")),
                ("word2", 3, tr("the word at the end of the trail"))):
            self.add_grade_element(title=no_tr(f"trail_{name}"), max_grade=points, grade_part=part1,
                                   grade=points * int(_norm(answers.get(name)) == found[name]), description=description)

        # -- part 2 ----------------------------------------------------------------------------
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — An API from the shell"))
        self.increment_section_counter(0)
        api, theme = plan["api"], plan["theme"]
        self.question_dummy(
            section=self.section(1),
            title=tr("Four changes by hand"),
            hash="c3146c7af95e9155",
            description=tr("""
Sections @@ref:api@@ and @@ref:methods@@. `{url}` is a collection. Look at it first: the whole list, one object, only
those of one place (`?place=...`); `http://api.{domain}/` names the fields and their types.

With `curl`, make these four changes, and nothing else. **Create** one {one}, and **replace** `{put_code}`, whole:

| field | the new {one} | the new content of `{put_code}` |
|---|---|---|
{fields}

Then:

- in `{patch_code}`, change two things and leave the rest as it is: `state` becomes `broken`, and `place` is **removed**
  (not empty, not `null`: gone);
- delete `{delete}`.

What the API does not accept, it refuses, and says why. If something went wrong, `curl -X POST
http://api.{domain}/reset` puts everything back as it was at the beginning. The evaluation reads what the collection
holds, and which requests did it.
""").format(url=d.collection, domain=d.domain, one=theme["one"], put_code=api["put"][0], patch_code=api["patch"][0],
            delete=api["delete"], fields="\n".join(f"| `{name}` | {value} | {api['put'][1][name]} |"
                                                   for name, value in api["create"].items()))
            + hint(tr("""
**Hint 1.** The first table of section @@ref:api@@ says which method goes to the collection and which one to an object;
the second one has the options of `curl`.
"""))
            + hint(tr("""
**Hint 2.**

- `--json` sends a `POST`; with `-X` it sends the same body with another method.
- The numbers of JSON have no quotes: `"4"` is refused where a number is wanted.
- A `PUT` with only the fields that change would lose the others. For the third change this is not what you want.
- `PATCH` with `--json` is refused: 415, and the header `Accept` of the answer names the type it reads. With `-H` you
  choose the `Content-Type`, with `-d` you give the body.
- In this type of body, `null` means "remove this field".
- Two `POST` create two objects: look at the list before you try again.
"""), level=2)
            + hint(tr("""
**Hint 3.** The four requests:
""") + _code("\n".join([f"url={d.collection}", *api_lines(d)]), "bash"), level=3)
            + instructor(tr("""
**Solution.** The four requests, then a look at the result:
""") + _code("\n".join([f"url={d.collection}", *api_lines(d), "curl -sS $url | jq ."]), "bash") + tr("""
The state `solve_part2` starts again from the beginning before it makes them.
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("sync.sh: a server that follows a file"),
            hash="0d6faece615dc290",
            description=tr("""
Section @@ref:api@@. Write `sync.sh` with `curl` and `jq`: after it, the collection holds exactly the objects of the
file. Read the top of the script, then try it on `depot`:

| command | what must happen |
|---|---|
| `./sync.sh wanted.json {url}` | the collection is like the file; `echo $?` shows 0 |
| the same again | nothing to do: not one `PUT`, `POST` or `DELETE` |
| `./sync.sh wanted.json http://depot.{domain}/nothing` | a message, a status other than 0 |

`curl -X POST http://depot.{domain}/reset` puts the collection back. The evaluation uses another file and another
server: names with quotes, spaces and accents, a server whose list cannot be read (then nothing may be written or
deleted), one that refuses the changes.
""").format(url=d.depot, domain=d.domain)
            + hint(tr("""
**Hint 1.** Section @@ref:api@@: the examples of `jq`, the remark on `curl -f`, and the first line of a script that
notices errors.
"""))
            + hint(tr("""
**Hint 2.**

- `PUT` on `URL/CODE` creates the object when it does not exist: creating and replacing are the same request.
- Turn each list into an object, one key per code, its value being the other fields: then the comparison is
  `$wanted[$code] == $there[$code]`.
- `keys[]` prints the codes one per line; with `jq -r` a `for` loop of the shell can read them.
- Leave out the codes for which both sides are equal: the second run then writes nothing.
- Send what `jq` prints straight to `curl`, with `--json @-`: no quote and no accent can break it.
- Without `-f`, a list that cannot be read looks like an empty one, and your script would write everything again.
  Without `pipefail`, the failure of `curl` before a `|` is not seen.
- To see the requests: `bash -x sync.sh ...`.
"""), level=2)
            + hint(tr("""
**Hint 3.** What comes after `url=$2`:
""") + solution("sync.sh", "bash"), level=3)
            + instructor(tr("""
**Solution.** What comes after `url=$2`:
""") + solution("sync.sh", "bash") + tr("""
A `POST` cannot be used here: the server would choose the codes.
""")),
        )
        self._elements(part2, report, (
            ("api_created", 3, tr("the new object is there, once, created by a POST")),
            ("api_replaced", 2, tr("the object replaced has the new fields and no other")),
            ("api_patched", 2, tr("two fields changed by a PATCH, the others as they were")),
            ("api_deleted", 2, tr("the object to delete is gone")),
            ("api_others", 1, tr("nothing else has changed")),
            ("sync_creates", 2, tr("sync.sh: what is missing on the server is created")),
            ("sync_updates", 2, tr("sync.sh: what differs is replaced, what is the same is left alone")),
            ("sync_deletes", 2, tr("sync.sh: what is not in the file is deleted, nothing else")),
            ("sync_again", 2, tr("sync.sh: a second run writes nothing, and ends with 0")),
            ("sync_fails", 2, tr("sync.sh: a server that fails is noticed; nothing is written without its list")),
        ))

        # -- part 3 ----------------------------------------------------------------------------
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Who is asking?"))
        self.increment_section_counter(0)
        members, gate = plan["members"], plan["gate"]
        login, password, _ = members["accounts"][0]
        self.question_dummy(
            section=self.section(1),
            title=tr("members.py: a session"),
            hash="cd1c0b5c3748bd6d",
            description=tr("""
Section @@ref:cookies@@. `members.py PORT` is a site where members sign in. The pages are given; the session is yours.
Read the top of the file, then write `sign_in()`, `member()` and `sign_out()`.

Try it in Firefox with `{login}` and the password `{password}` (the tab *Storage* of the tools, F12, shows the
cookie), and with `curl`:

```
curl -i -c jar -d login={login} -d password={password} localhost:9000/login
curl -i -b jar localhost:9000/me
```

Then **keep a copy of the cookie**, sign out in the browser, and use the copy: `curl -i -b jar localhost:9000/me` must
send you to `/login`. `try-server members 9000` plays all this.
""").format(login=login, password=password)
            + hint(tr("""
**Hint 1.** Section @@ref:cookies@@: the table of the attributes, one for each wish at the top of the file, and the
paragraph *A session*.
"""))
            + hint(tr("""
**Hint 2.**

- `sessions` is what the server remembers. Signing in adds a line to it, signing out removes **one**.
- The value of the cookie: `secrets.token_urlsafe(32)`, new at each sign-in, also for the same member.
- An unknown login must not make the program fail: `MEMBERS[login]` raises a `KeyError`.
- Do not write `Secure`: this server speaks HTTP, and the browser would throw the cookie away.
- Without `Path=/`, all seems right as long as every page is at the root; do not rely on it.
- To make a browser forget a cookie: the same name, the same path, `Max-Age=0`. This alone does not close the session.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `members.py`:
""") + solution("members.py"), level=3)
            + instructor(tr("""
**Solution.** The functions of `members.py`:
""") + solution("members.py") + tr("""
`SameSite=Strict` is accepted as well. A signed cookie without anything on the server cannot be closed: a copy would
still work after the sign-out.
""")),
        )
        plain, colon, administrator = gate["accounts"]
        self.question_dummy(
            section=self.section(1),
            title=tr("gate.py: a password, then a token"),
            hash="267ece0346fe9f24",
            description=tr("""
Section @@ref:auth@@. `gate.py` is an API for programs. Read the top of the file, then write `person()`, `holder()` and
`answer()`. The three accounts are in `PASSWORDS`; `{administrator}` is the administrator.

| command | what must happen |
|---|---|
| `curl -i -u {login}:{password} localhost:9000/report` | 200 and the report |
| `curl -i -u '{colon}:{colon_password}' localhost:9000/report` | the same: this password holds a colon |
| `curl -i -u {login}:wrong localhost:9000/report` | 401 and `WWW-Authenticate: Basic realm="{realm}"` |
| `curl -sS -u {login}:{password} -X POST localhost:9000/token` | a JSON object with a new token |
| `curl -i -H 'Authorization: Bearer THE_TOKEN' localhost:9000/items` | 200 and the list |
| the same with `-X DELETE` | 403: `{login}` is not the administrator |

Start it with a short life, `./gate.py 9000 5`, to see a token die. `try-server gate 9000` waits for it, with
`./gate.py 9000 2`.
""").format(administrator=administrator[0], login=plain[0], password=plain[1], colon=colon[0], colon_password=colon[1],
            realm=gate["realm"])
            + hint(tr("""
**Hint 1.** Section @@ref:auth@@: the two shapes of the header, the remark on the first colon, and the difference
between 401 and 403.
"""))
            + hint(tr("""
**Hint 2.**

- `request.headers.get("Authorization")` is `None` when there is no header.
- `text.partition(" ")` and `text.partition(":")` cut at the **first** one; `split(":")` would cut a password in three.
- `base64.b64decode()` and `.decode()` raise a `ValueError` (or one of its kinds) on nonsense: this is a 401, not a 500.
- A token that was given is kept with its owner **and** the time of its end, `time.time() + lifetime`.
- `expires_in` is a number, not a text.
- An unknown token and one that is over get the same answer: 401 with `Bearer`. A good token of the wrong person: 403,
  without `WWW-Authenticate`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `gate.py`:
""") + solution("gate.py"), level=3)
            + instructor(tr("""
**Solution.** The functions of `gate.py`:
""") + solution("gate.py") + tr("""
On a real site the passwords would be hashed, and compared with `hmac.compare_digest()`, in constant time.
""")),
        )
        self._elements(part3, report, (
            ("members_session", 4, tr("members.py: two members sign in and see their own page; nobody else gets in")),
            ("members_cookie", 3, tr("members.py: the attributes of the cookie: every page, its life, not for scripts, "
                                     "not from other sites")),
            ("members_secret", 2, tr("members.py: the value of the cookie cannot be guessed and tells nothing")),
            ("members_logout", 3, tr("members.py: after the sign-out a copy of the cookie is worth nothing; the other "
                                     "device stays signed in")),
            ("gate_basic", 3, tr("gate.py: the right names and passwords pass, everything else gets a 401 that says "
                                 "what is wanted")),
            ("gate_token", 3, tr("gate.py: a token works for its time, 401 without a good one, 403 without the right")),
        ))

        # -- part 4 ----------------------------------------------------------------------------
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — Caches"))
        self.increment_section_counter(0)
        self.question_dummy(
            section=self.section(1),
            title=tr("fresh.sh: download only what changed"),
            hash="84ab68dc1d3c74fb",
            description=tr("""
Section @@ref:caches@@. `http://news.{domain}/report` has an `ETag`. Write `fresh.sh`, with `curl`, so that a copy of
it is always right and seldom downloaded.

| command | what must happen |
|---|---|
| `./fresh.sh http://news.{domain}/report /tmp/report` | the file is there, with `/tmp/report.etag` |
| the same again | the server answers 304, the file stays |
| `curl -X POST http://news.{domain}/report/change`, then the same | the new report |
| `curl -X POST http://news.{domain}/report/break`, then the same | an error 500: a message, a status other than 0 |
| `rm /tmp/report`, then the same | the file is back |

After the error the file must be **as it was**, and the next run must work again.
""").format(domain=d.domain)
            + hint(tr("""
**Hint 1.** The last paragraph of section @@ref:caches@@ has the two options of `curl` and the two traps.
"""))
            + hint(tr("""
**Hint 2.**

- `curl -v` shows whether the request carries `If-None-Match`, and the 304.
- Without `-f`, the page of an error 500 takes the place of your file.
- Download into `"$file.new"`, and `mv` it when all went well. The same for the ETag: an ETag that is newer than its
  file is the worst case, the script would never download again.
- After a 304 the new file does not exist, or is empty: do not move it. The option `-w` can print the status.
- When the file is gone, the ETag must go too: with a 304 you would get nothing.
"""), level=2)
            + hint(tr("""
**Hint 3.** What comes after `file=$2`:
""") + solution("fresh.sh", "bash"), level=3)
            + instructor(tr("""
**Solution.** What comes after `file=$2`:
""") + solution("fresh.sh", "bash") + tr("""
The simplest attempt, `curl --etag-compare X --etag-save X -o FILE`, does well until the first error: the page of the
500 replaces the file, its old ETag stays, and the next runs get a 304 for a file that is wrong.
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("cached.py: what the caches may do"),
            hash="8dd89a4d6ac8d47d",
            description=tr("""
Section @@ref:caches@@, now on the side of the server. Read the top of `cached.py`, then write `version()`, `names()`
and `answer()`. Start it with a page: `./cached.py 9000 page.html`.

1. `GET /`: the content of the file, read again each time, with its ETag. Try `curl -i`, then
   `curl -i -H 'If-None-Match: THE_ETAG'` (with its double quotes), then change the file and ask again.
2. The three policies of `Cache-Control`: the page `/`, the script `{script}`, the page `/me`.
3. `PUT /` with `If-Match`: 204, 412 or 428.

`try-server cached 9000` plays a cache, then two people who change the page at the same time.
""").format(script=plan["cached"]["script"])
            + hint(tr("""
**Hint 1.** Section @@ref:caches@@: the table of `Cache-Control`, the exchange with `If-None-Match`, *The usual
recipe*, and the paragraph on `If-Match`.
"""))
            + hint(tr("""
**Hint 2.**

- The double quotes are part of the ETag: `ETag: "abc"`.
- The time or the size of the file is not a good version: two changes in one second, or of the same length, look the
  same. A hash of the content is.
- `If-None-Match` may name several versions, with or without `W/`: look for the quoted texts, `re.findall()`.
- A 304 repeats `ETag` and `Cache-Control`; `web.py` leaves out the body.
- *May keep it, but must ask*: this is `no-cache`, not `no-store`. For `/me`, another line of the table.
- For the `PUT`, read the version, compare and write **inside** `with lock:`, or two people pass at the same time.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `cached.py`:
""") + solution("cached.py"), level=3)
            + instructor(tr("""
**Solution.** The functions of `cached.py`:
""") + solution("cached.py") + tr("""
For the page, `max-age=0` is accepted as well as `no-cache`; for `/me`, `private` alone or with a `max-age`, and
`no-store`.
""")),
        )
        self._elements(part4, report, (
            ("fresh_same", 2, tr("fresh.sh: the second run sends the ETag it has, and the file stays right")),
            ("fresh_changed", 2, tr("fresh.sh: a new version replaces the file, an error does not and is told, a file "
                                    "that is gone comes back")),
            ("cached_etag", 2, tr("cached.py: the page with an ETag that changes with its content, and only then")),
            ("cached_304", 3, tr("cached.py: 304 without a body for the present version, however it is named; 200 for "
                                 "another one")),
            ("cached_script", 1, tr("cached.py: the script may be kept for a year by everybody")),
            ("cached_page", 2, tr("cached.py: the page may be kept, and must be asked for again each time")),
            ("cached_private", 2, tr("cached.py: no shared cache may keep the page of one person")),
            ("cached_match", 2, tr("cached.py: a change made on an old version is refused, one without a version too")),
        ))

        # -- part 5 ----------------------------------------------------------------------------
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — Pages of another site"))
        cors, (first, second, other) = plan["cors"], d.pages
        self.question_dummy(
            section=self.section(0),
            title=tr("cors.py: who may read, and what"),
            hash="89025a9fe4109435",
            description=tr("""
Section @@ref:cors@@. `cors.py` has an API that works: `api()`. Pages of two other sites must be able to use it, and
nobody else's. Write `answer()`; the top of the file says what is allowed.

`dev` has three more names, `{first}`, `{second}` and `{other}`: with them you see what a browser does. In two
terminals:

```
./cors.py 9000
python3 -m http.server 8000 -d pages
```

then `firefox-esr http://{first}:8000 http://{other}:8000 &`: the same page twice, from an origin that is allowed and
from one that is not. Its buttons call your server. When something is refused, the console (F12) gives the reason, and
the tab *Network* the headers.

1. Reading: `GET /stock` and `GET /stock/none` (a 404) from both allowed origins; from the others the browser must
   refuse.
2. The question before a `PUT`: `OPTIONS`, with the header `{token}`. No `DELETE`.
3. The cookies: `GET /me` with the box ticked.
4. The script of the page reads the header `{exposed}`.
5. What the caches must know, in **every** answer, also to those who are refused and to those who send no `Origin`.

`try-server cors 9000` plays pages of many origins, some of which look like the right ones.
""").format(first=first, second=second, other=other, token=cors["token"], exposed=cors["exposed"])
            + hint(tr("""
**Hint 1.** Section @@ref:cors@@: a table for the answers that are read, an example of the question `OPTIONS`, and the
four usual mistakes.
"""))
            + hint(tr("""
**Hint 2.**

- `api(request)` returns an `Answer` whose `headers` is a list of pairs: add yours, for a 404 as for a 200.
- `Access-Control-Allow-Origin` holds **one** origin, the one of the request, once you have found it in `ALLOWED`.
  With the cookies `*` is refused.
- An origin that is not allowed gets the normal answer without these headers: it is the browser that hides it.
- `OPTIONS` never reaches `api()`: answer 204 yourself, with the methods and the headers allowed.
- The case of the names of headers does not matter, the one of the methods does.
- `Vary: Origin` does not depend on anything: put it first, outside every `if`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The function of `cors.py`:
""") + solution("cors.py"), level=3)
            + instructor(tr("""
**Solution.** The function of `cors.py`:
""") + solution("cors.py") + tr("""
The evaluation plays a browser that follows the rules of the Fetch standard. The pages `http://{first}` (port 80) and
`http://{first}:8000.evil.example` are among the origins that must be refused.
""").format(first=first)),
        )
        self._elements(part5, report, (
            ("cors_allowed", 3, tr("the pages of both origins read the stock, and the errors too")),
            ("cors_others", 3, tr("the pages of any other origin read nothing, even when the name looks right")),
            ("cors_preflight", 4, tr("PUT with JSON and the header is allowed, DELETE is not, and other origins cannot "
                                     "write")),
            ("cors_cookies", 2, tr("the pages of the allowed origins may send the cookies of the visitor")),
            ("cors_vary", 2, tr("every answer says that it depends on the origin")),
            ("cors_exposed", 2, tr("the scripts of the pages can read the header with the sum")),
        ))

        # -- part 6 ----------------------------------------------------------------------------
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — A client that copes"))
        self.increment_section_counter(0)
        harvest = plan["harvest"]
        self.question_dummy(
            section=self.section(1),
            title=tr("harvest.py: a list in pages, a server in trouble"),
            hash="0e70797a4e2c366c",
            description=tr("""
Section @@ref:retry@@. `http://news.{domain}/records` is a list in three pages, on a server that has troubles: look at
it first with `curl -i`, and follow its links by hand. Read the top of `harvest.py`, then write `get()` and
`following()`.

| command | what must happen |
|---|---|
| `./harvest.py http://news.{domain}/records` | every name once, in order, status 0 |
| `./harvest.py http://news.{domain}/records/gone` | a message and status {refused}, at once |
| `time ./harvest.py http://news.{domain}/records/down` | {tries} requests, a message, status {given_up} |

In the first case the server answers 429, then 503, then cuts an answer in the middle, before all goes well.
""").format(domain=d.domain, refused=webprog.REFUSED, given_up=webprog.GIVEN_UP, tries=harvest["tries"])
            + hint(tr("""
**Hint 1.** Section @@ref:retry@@: the table of what may be asked again, the one of the exceptions of Python, and the
paragraph on lists in pages.
"""))
            + hint(tr("""
**Hint 2.**

- `urlopen(url, timeout=SILENCE)`; without the time-out, a silent server stops your program for ever.
- Read the whole body **inside** the `try`: an answer that is cut raises its exception in `read()`, and `IncompleteRead`
  is not an `OSError`.
- Catch `HTTPError` first. 429: the delay is the one of `Retry-After`. 4xx: `raise Stop({refused}, ...)`. 5xx: like a
  server that does not answer.
- The tries are counted for each page, and there is no delay after the last one.
- The same page must not be printed twice: `main()` prints a page once `get()` has returned it whole.
- `following()`: there are several links in the header; `re.findall()` finds them with their `rel`, `urljoin()` makes
  the address complete.
""").format(refused=webprog.REFUSED), level=2)
            + hint(tr("""
**Hint 3.** The functions of `harvest.py`:
""") + solution("harvest.py"), level=3)
            + instructor(tr("""
**Solution.** The functions of `harvest.py`:
""") + solution("harvest.py") + tr("""
The evaluation measures the time between two requests: at least the `Retry-After`, and delays that grow. A random part
added to them is accepted.
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("order.py: once, not twice"),
            hash="1c80b82126317355",
            description=tr("""
Section @@ref:retry@@, the paragraph *And a `POST`?*. `http://news.{domain}/orders` takes orders, and often loses its
answer **after** having taken one. `GET` on the same address shows the last orders.

Try it first by hand: `curl --json '{{"item": "{item}"}}' http://news.{domain}/orders` once or twice, then look at the
list. Then write `order.py`: `./order.py http://news.{domain}/orders {item}` prints one number, and the list holds one
more order, whatever happened on the way. An `ITEM` that does not exist: status {refused}, at once.
""").format(domain=d.domain, item=harvest["items"][0], refused=webprog.REFUSED)
            + hint(tr("""
**Hint 1.** Section @@ref:retry@@: how the server knows that two requests are the same order. The delays and the
exceptions are those of `harvest.py`.
"""))
            + hint(tr("""
**Hint 2.**

- `uuid.uuid4()` gives a random name. Draw it **once**, before the loop: a new one per request would be a new order each
  time, and a fixed one would make tomorrow's order the same as today's.
- `urllib.request.Request(url, data, headers, method="POST")`; the data are bytes, `json.dumps(...).encode()`.
- A lost answer is a `RemoteDisconnected`, which is a `ConnectionError`, thus an `OSError`.
- Print only the number, on the standard output; the messages go to the standard error.
"""), level=2)
            + hint(tr("""
**Hint 3.** The function of `order.py`:
""") + solution("order.py"), level=3)
            + instructor(tr("""
**Solution.** The function of `order.py`:
""") + solution("order.py")),
        )
        self._elements(part6, report, (
            ("harvest_pages", 3, tr("harvest.py: every record once, in order, by the links of the server")),
            ("harvest_wait", 2, tr("harvest.py: waits as long as a 429 says, then goes on")),
            ("harvest_again", 3, tr("harvest.py: gets over a 503, a silence and a cut answer; gives up after the last "
                                    "try, with growing delays")),
            ("harvest_gone", 2, tr("harvest.py: does not ask again after a 404")),
            ("order", 4, tr("order.py: one order, however many times it is sent; another one at the next run")),
        ))

        # -- part 7 ----------------------------------------------------------------------------
        part7 = self.add_grade_part(no_tr("part7"), tr("Part 7 — Three programs to repair"))
        self.increment_section_counter(0)
        says, look, cause = ticket(d, "guestbook")
        self.question_dummy(
            section=self.section(1),
            title=tr("Ticket 1: repair/guestbook.py"),
            hash="fc5969e47562c202",
            description=tr("""
Section @@ref:look@@. The three programs of `repair/` were written by somebody who has left, without `web.py`. Each
one has **one fault**, against HTTP and not against Python. Look at the exchange first, then change as little as you
can.

`guestbook.py PORT` is a guest book. The user writes:

""") + says + tr("""

Start it on `dev`, `./repair/guestbook.py 9000`, and sign it in Firefox or with `curl`. `try-server guestbook 9000`
plays visitors and a robot.
""")
            + hint(tr("""
**Hint 1.** Sections @@ref:methods@@, @@ref:body@@ and @@ref:forms@@. `curl -i` shows what the program sends, whatever
its code says.
"""))
            + hint(tr("""
**Hint 2.** """) + look + no_tr("\n"), level=2)
            + hint(tr("""
**Hint 3.** """) + cause + no_tr("\n") + repair_lines(d, "guestbook"), level=3)
            + instructor(tr("""
**Solution.** """) + cause + no_tr("\n") + repair_lines(d, "guestbook")),
        )
        says, look, cause = ticket(d, "files")
        self.question_dummy(
            section=self.section(1),
            title=tr("Ticket 2: repair/files.py"),
            hash="27e98882278ccf8b",
            description=tr("""
`files.py PORT DIRECTORY` serves the files of a directory. The user writes:

""") + says + tr("""

Start it with the files that are given, `./repair/files.py 9000 samples`, and open `http://localhost:9000/`.
`try-server files 9000` asks for each of them.
""")
            + hint(tr("""
**Hint 1.** Sections @@ref:status@@ and @@ref:body@@. Compare the headers with the file, and with what the user says.
"""))
            + hint(tr("""
**Hint 2.** """) + look + no_tr("\n"), level=2)
            + hint(tr("""
**Hint 3.** """) + cause + no_tr("\n") + repair_lines(d, "files"), level=3)
            + instructor(tr("""
**Solution.** """) + cause + no_tr("\n") + repair_lines(d, "files")),
        )
        says, look, cause = ticket(d, "notify")
        self.question_dummy(
            section=self.section(1),
            title=tr("Ticket 3: repair/notify.py"),
            hash="210bcd39a3039601",
            description=tr("""
`notify.py URL TEXT` sends a message to a service and prints its answer. The user writes:

""") + says + tr("""

The service is at `http://news.{domain}/hooks/1`: try `./repair/notify.py http://news.{domain}/hooks/1 hello`.
""").format(domain=d.domain)
            + hint(tr("""
**Hint 1.** Sections @@ref:status@@ and @@ref:body@@. This time the program is the client: `curl -v` shows what the
service answers to a client that does it right.
"""))
            + hint(tr("""
**Hint 2.** """) + look + no_tr("\n"), level=2)
            + hint(tr("""
**Hint 3.** """) + cause + no_tr("\n") + repair_lines(d, "notify"), level=3)
            + instructor(tr("""
**Solution.** """) + cause + no_tr("\n") + repair_lines(d, "notify")),
        )
        self._elements(part7, report, (
            ("repair_guestbook", 5, tr("guestbook.py: a reload adds nothing, a robot deletes nothing, the page is "
                                       "whole; signing and deleting still work")),
            ("repair_files", 5, tr("files.py: every file with its type, 404 for the others, no body after a HEAD")),
            ("repair_notify", 5, tr("notify.py: the message arrives where the service has moved, its answer can be "
                                    "read, a failure is told")),
        ))

        # -- bonus: ws -------------------------------------------------------------------------
        bonus_ws = self.add_grade_part(no_tr("bonus_ws"), tr("Bonus — A conversation: WebSocket"))
        self.question_dummy(
            section=self.section(0),
            title=tr("ws.py: the frames by hand"),
            hash="c6ac73faa22c75e9",
            description=tr("""
Section @@ref:ws@@. Write the functions of `ws.py`. To the text `hello` the server answers `{word} olleh`.

Try it with the page of part 5: `python3 -m http.server 8000 -d pages`, then `firefox-esr http://localhost:8000 &` and
the button *open /chat*. `try-server ws 9000` sends short and long texts, a ping and a close, and shows the frames.
""").format(word=plan["ws"]["word"])
            + hint(tr("""
**Hint 1.** Section @@ref:ws@@ has the opening exchange, the layout of a frame, and the two frames of `Hello`: test
`read_frame()` and `write_frame()` with them.
"""))
            + hint(tr("""
**Hint 2.**

- `accept()`: `hashlib.sha1(...).digest()`, not `hexdigest()`, then `base64.b64encode()`.
- 101 needs the three headers `Upgrade`, `Connection` and `Sec-WebSocket-Accept`.
- `head[0] & 0x0F` is the kind, `head[1] & 0x7F` the size. When it is 126, `int.from_bytes(connection.read(2), "big")`.
- `connection.read(2)` returns less than 2 bytes when the client is gone: end the loop.
- Decode the text before you turn it backwards: turned as bytes, an accent breaks.
- The answer of a server has no mask, and the size of a long one is written on 3 bytes: 126, then 2 bytes.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `ws.py`:
""") + solution("ws.py"), level=3)
            + instructor(tr("""
**Solution.** The functions of `ws.py`:
""") + solution("ws.py")),
        )
        self._elements(bonus_ws, report, (
            ("ws_handshake", 2, tr("the connection is opened with the right proof")),
            ("ws_messages", 2, tr("texts of every size are answered, one frame each, without a mask")),
            ("ws_control", 2, tr("a pong for a ping, a close for a close, then the end of the connection")),
        ), bonus=True)

        # -- bonus: ranges ---------------------------------------------------------------------
        bonus_ranges = self.add_grade_part(no_tr("bonus_ranges"), tr("Bonus — A file in several times"))
        self.question_dummy(
            section=self.section(0),
            title=tr("ranges.py: the part that is missing"),
            hash="95fbed0fe127ba2c",
            description=tr("""
Section @@ref:ranges@@. Write `place()` and `answer()` of `ranges.py`. Then cut a download and let `curl` finish it:

```
curl -s localhost:9000/file | head -c 700 > part
curl -C - -o part localhost:9000/file && wc -c part
```

`curl -i -r 0-99`, `-r 1700-`, `-r -70` and `-r 5000-` show the four cases. `try-server ranges 9000` tries them, and
`If-Range`.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:ranges@@, and the list at the top of the file.
"""))
            + hint(tr("""
**Hint 2.**

- Both ends count: `bytes=0-99` is `CONTENT[0:100]`.
- `re.fullmatch(r"bytes=(\\d*)-(\\d*)", header)` reads every form; `bytes=-` alone is not one of them.
- `bytes=-70` is not "from 0 to 70".
- The last byte is never larger than `size - 1`, also in `Content-Range`.
- 416 has a `Content-Range` too, with a star in place of the two numbers.
- `If-Range` with another version: forget `Range`, 200 and everything.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `ranges.py`:
""") + solution("ranges.py"), level=3)
            + instructor(tr("""
**Solution.** The functions of `ranges.py`:
""") + solution("ranges.py")),
        )
        self._elements(bonus_ranges, report, (
            ("ranges_parts", 2, tr("the whole file, and every form of range with the right bytes and Content-Range")),
            ("ranges_refused", 1, tr("416 and the size for a place after the end")),
            ("ranges_changed", 1, tr("If-Range: the part of the same version, the whole file of another one")),
        ), bonus=True)

        # -- bonus: events ---------------------------------------------------------------------
        bonus_events = self.add_grade_part(no_tr("bonus_events"), tr("Bonus — News as they come"))
        self.question_dummy(
            section=self.section(0),
            title=tr("events.py: an answer that never ends"),
            hash="40b953d6042bebaa",
            description=tr("""
Section @@ref:events@@. Write `event()`, `stream()` and `answer()` of `events.py`. In one terminal
`curl -N localhost:9000/news`, in another one `curl -d 'the first news' localhost:9000/publish`: it appears at once.

In Firefox, `http://localhost:9000/` is a page that listens; the program gives it. Stop the server while the page
listens, then start it again: Firefox comes back by itself after some seconds, with `Last-Event-ID` (F12, tab
*Network*). Your new server has forgotten the old news and counts from 1 again: this page shows a news only when its
number is larger than the last one that it saw. `try-server events 9000` listens, leaves, and comes back.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:events@@: the lines of an event, and the last paragraph for Python.
"""))
            + hint(tr("""
**Hint 2.**

- One `data:` line per line of the text, and an empty line at the end of each event: without it the browser waits.
- `news[last]` is the event number `last + 1`: the numbers begin at 1.
- `with changed: changed.wait_for(lambda: len(news) > last)` sleeps until there is something; `/publish` calls
  `changed.notify_all()`, also inside `with changed:`.
- Do the `yield` **outside** the `with`: a page that reads slowly would stop everybody.
- `request.headers.get("Last-Event-ID")` is a text, or `None`.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `events.py`:
""") + solution("events.py"), level=3)
            + instructor(tr("""
**Solution.** The functions of `events.py`:
""") + solution("events.py")),
        )
        self._elements(bonus_events, report, (
            ("events_live", 2, tr("the old news, then each new one as soon as it is published")),
            ("events_back", 2, tr("a page that comes back gets what it missed, and nothing twice")),
        ), bonus=True)

        # -- bonus: speak ----------------------------------------------------------------------
        bonus_speak = self.add_grade_part(no_tr("bonus_speak"), tr("Bonus — One address, several forms"))
        languages = plan["speak"]["languages"]
        self.question_dummy(
            section=self.section(0),
            title=tr("speak.py: the language and the size"),
            hash="9c7d21e1d1e392d4",
            description=tr("""
Section @@ref:negotiation@@. Write `wishes()`, `language()` and `answer()` of `speak.py`.

| command | answer |
|---|---|
| `curl -i localhost:9000/` | in `{first}`, the first one of `TEXTS` |
| `curl -i -H 'Accept-Language: {second};q=0.3, {third}-CH;q=0.8' localhost:9000/` | in `{third}` |
| `curl -i -H 'Accept-Language: xx, {second};q=0' localhost:9000/` | in `{first}` |
| `curl -v --compressed localhost:9000/` | `Content-Encoding: gzip` in the headers, the text on the screen |

`try-server speak 9000` asks for more.
""").format(first=languages[0], second=languages[1], third=languages[2])
            + hint(tr("""
**Hint 1.** Section @@ref:negotiation@@, the list after the table. The two headers have the same shape: `wishes()` reads
both.
"""))
            + hint(tr("""
**Hint 2.**

- Cut at the commas, then at the semicolon, and `strip()` each piece. No `q`: 1.0.
- `sorted()` keeps the order of those that are equal.
- `nl-BE` → `nl`: `name.partition("-")[0]`.
- `q=0` must be left out, for a language as for gzip.
- `gzip.compress()` takes bytes. The header is `Content-Encoding`; the `Content-Type` stays the one of the text.
- `Vary` names both headers, in every answer, also when nothing was asked for.
"""), level=2)
            + hint(tr("""
**Hint 3.** The functions of `speak.py`:
""") + solution("speak.py"), level=3)
            + instructor(tr("""
**Solution.** The functions of `speak.py`:
""") + solution("speak.py")),
        )
        self._elements(bonus_speak, report, (
            ("speak_languages", 2, tr("the language that the client likes best among those that exist, and its name")),
            ("speak_encodings", 1, tr("compressed only for those who accept it")),
            ("speak_vary", 1, tr("the answer says on which headers it depends")),
        ), bonus=True)


# written in English first: no other language yet
_TRANSLATIONS = {'fr': {
    "HTTP by hand (requests, APIs, sessions, caches, CORS, clients that cope)": "HTTP à la main (requêtes, API, sessions, caches, CORS, clients robustes)",
    "**Contents**\n": """**Sommaire**
""",
    "A request and its answer": "Une requête et sa réponse",
    """
The browser, or any other **client**, opens a TCP connection to the **server** and writes a request. The server writes
one answer. Both are texts of the same shape: a first line, headers, an empty line, and sometimes a body.

```
GET /books?sort=title HTTP/1.1            the request line: method, target, version
Host: www.example.org                     the headers, one per line
Accept: text/html
                                          an empty line: the headers are over
```

```
HTTP/1.1 200 OK                           the status line: version, status, a word for people
Content-Type: text/html; charset=utf-8
Content-Length: 35

<!doctype html><title>Books</title>       the body
```

- Every line of the head ends with the two characters **CR LF** (`\\r\\n`), the empty line too. A text file of Linux
  ends its lines with LF alone.
- A header is `Name: value`, without a space before the colon. The case of the name does not matter.
- `Host` is compulsory: one address often carries many sites, and this header says which one is wanted.
- Nothing links two requests: the server forgets the first one before it reads the second. Everything that looks like a
  memory (a basket, a member who is signed in) is built with headers.

HTTP/2 and HTTP/3 carry the same methods, headers and statuses in a binary form; what this course says holds for them.

**By hand.** `nc` opens a TCP connection and sends what it reads. Two ways to write the right ends of lines:

```bash
printf 'GET / HTTP/1.1\\r\\nHost: www.example.org\\r\\nConnection: close\\r\\n\\r\\n' | nc www.example.org 80
sed 's/$/\\r/' typed.txt > request.http ; nc www.example.org 80 < request.http
```

`cat -A request.http` shows them: each line of the head must end with `^M$`. (`sed` adds one CR at the end of every
line, each time it runs: once is enough, and not in a body.)
""": """
Le navigateur, ou tout autre **client**, ouvre une connexion TCP vers le **serveur** et écrit une requête. Le serveur
écrit une réponse. Les deux sont des textes de même forme : une première ligne, des en-têtes, une ligne vide, et parfois
un corps.

```
GET /books?sort=title HTTP/1.1            la ligne de requête : méthode, cible, version
Host: www.example.org                     les en-têtes, un par ligne
Accept: text/html
                                          une ligne vide : fin des en-têtes
```

```
HTTP/1.1 200 OK                           la ligne de statut : version, statut, un mot pour les humains
Content-Type: text/html; charset=utf-8
Content-Length: 35

<!doctype html><title>Books</title>       le corps
```

- Chaque ligne de la tête du message se termine par les deux caractères **CR LF** (`\\r\\n`), la ligne vide aussi. Un
  fichier texte de Linux termine ses lignes par LF seul.
- Un en-tête s'écrit `Nom: valeur`, sans espace avant les deux-points. La casse du nom est sans importance.
- `Host` est obligatoire : une même adresse porte souvent de nombreux sites, et cet en-tête dit lequel est demandé.
- Rien ne relie deux requêtes : le serveur oublie la première avant de lire la seconde. Tout ce qui ressemble à une
  mémoire (un panier, un membre connecté) est construit avec des en-têtes.

HTTP/2 et HTTP/3 transportent les mêmes méthodes, en-têtes et statuts sous une forme binaire ; ce que dit ce cours vaut
aussi pour eux.

**À la main.** `nc` ouvre une connexion TCP et envoie ce qu'il lit. Deux façons d'écrire les bonnes fins de ligne :

```bash
printf 'GET / HTTP/1.1\\r\\nHost: www.example.org\\r\\nConnection: close\\r\\n\\r\\n' | nc www.example.org 80
sed 's/$/\\r/' typed.txt > request.http ; nc www.example.org 80 < request.http
```

`cat -A request.http` les montre : chaque ligne de la tête doit se terminer par `^M$`. (`sed` ajoute un CR à la fin de
chaque ligne, à chaque passage : une fois suffit, et pas dans un corps.)
""",
    "The methods": "Les méthodes",
    """
The method says what the client wants done with the thing at this address.

| method | meaning | safe | idempotent |
|---|---|---|---|
| `GET` | give it to me | yes | yes |
| `HEAD` | the same answer as `GET`, without its body | yes | yes |
| `OPTIONS` | what may I do here? | yes | yes |
| `PUT` | here is the new content, whole | no | yes |
| `DELETE` | remove it | no | yes |
| `PATCH` | change this in it | no | no |
| `POST` | do something with this body: a form, a new object, an order | no | no |

- **Safe**: the request changes nothing. Robots, prefetching browsers and mail filters send `GET` requests that nobody
  asked for, to every link they see. Something that a `GET` deletes will be deleted.
- **Idempotent**: doing it twice gives the same state as doing it once. When an answer is lost, such a request can be
  sent again without a thought.
""": """
La méthode dit ce que le client veut faire de ce qui se trouve à cette adresse.

| méthode | sens | sûre | idempotente |
|---|---|---|---|
| `GET` | donne-le-moi | oui | oui |
| `HEAD` | la même réponse que `GET`, sans son corps | oui | oui |
| `OPTIONS` | que puis-je faire ici ? | oui | oui |
| `PUT` | voici le nouveau contenu, en entier | non | oui |
| `DELETE` | supprime-le | non | oui |
| `PATCH` | change ceci dedans | non | non |
| `POST` | fais quelque chose de ce corps : un formulaire, un nouvel objet, une commande | non | non |

- **Sûre** : la requête ne change rien. Les robots, les navigateurs qui préchargent des pages et les filtres de courrier
  envoient des requêtes `GET` que personne n'a demandées, vers tous les liens qu'ils voient. Ce qu'un `GET` peut
  supprimer sera supprimé.
- **Idempotente** : la faire deux fois donne le même état que la faire une fois. Quand une réponse se perd, une telle
  requête peut être renvoyée sans se poser de question.
""",
    "The statuses": "Les statuts",
    """
Three digits, and the first one says who must do something: `2..` it is done, `3..` look elsewhere, `4..` the request is
wrong, `5..` the server failed. The refusals are precise, and often a header says what to do next.

| status | meaning | goes with |
|---|---|---|
| 200 OK | here it is | |
| 201 Created | a new object exists | `Location`: its address |
| 204 No Content | done, nothing to show | never a body |
| 301, 308 | moved for good | `Location` |
| 302, 307 | elsewhere for the moment | `Location` |
| 303 See Other | done; now go and see this page | `Location` |
| 304 Not Modified | what you have is still good | never a body |
| 400 Bad Request | I cannot even read this | |
| 401 Unauthorized | who are you? | `WWW-Authenticate` |
| 403 Forbidden | I know who you are, and the answer is no | |
| 404 Not Found | nothing at this address | |
| 405 Method Not Allowed | not with this method | `Allow`: the ones that work |
| 406 Not Acceptable | not in one of the forms that you accept (`Accept`) | |
| 412 Precondition Failed | the condition of your request is false | |
| 415 Unsupported Media Type | I do not read this kind of body | sometimes `Accept`: the ones I read |
| 422 Unprocessable Content | I can read it, but it makes no sense | |
| 428 Precondition Required | say on which version you worked | |
| 429 Too Many Requests | slow down | `Retry-After` |
| 500 Internal Server Error | my program failed | |
| 503 Service Unavailable | not now | sometimes `Retry-After` |

A program reads the status, never the sentence. A page that says "Sorry, not found" with the status 200 exists, for
every robot, cache and script.

**Redirections and methods.** After 301, 302 or 303, clients go on with a `GET` without a body (for 301 and 302 the
standard wanted something else, but browsers have always done so). After 307 and 308 they send **the same request**
again: same method, same body.
""": """
Trois chiffres, et le premier dit qui doit agir : `2..` c'est fait, `3..` regardez ailleurs, `4..` la requête est
mauvaise, `5..` le serveur a échoué. Les refus sont précis, et souvent un en-tête dit quoi faire ensuite.

| statut | sens | accompagné de |
|---|---|---|
| 200 OK | voici | |
| 201 Created | un nouvel objet existe | `Location` : son adresse |
| 204 No Content | c'est fait, rien à montrer | jamais de corps |
| 301, 308 | déplacé pour de bon | `Location` |
| 302, 307 | ailleurs pour le moment | `Location` |
| 303 See Other | c'est fait ; allez maintenant voir cette page | `Location` |
| 304 Not Modified | ce que vous avez est encore bon | jamais de corps |
| 400 Bad Request | je n'arrive même pas à lire ceci | |
| 401 Unauthorized | qui êtes-vous ? | `WWW-Authenticate` |
| 403 Forbidden | je sais qui vous êtes, et la réponse est non | |
| 404 Not Found | rien à cette adresse | |
| 405 Method Not Allowed | pas avec cette méthode | `Allow` : celles qui conviennent |
| 406 Not Acceptable | pas sous une des formes que vous acceptez (`Accept`) | |
| 412 Precondition Failed | la condition de votre requête est fausse | |
| 415 Unsupported Media Type | je ne lis pas ce genre de corps | parfois `Accept` : ceux que je lis |
| 422 Unprocessable Content | je sais le lire, mais il n'a pas de sens | |
| 428 Precondition Required | dites sur quelle version vous avez travaillé | |
| 429 Too Many Requests | ralentissez | `Retry-After` |
| 500 Internal Server Error | mon programme a échoué | |
| 503 Service Unavailable | pas maintenant | parfois `Retry-After` |

Un programme lit le statut, jamais la phrase. Une page qui dit « Désolé, introuvable » avec le statut 200 existe, pour
tous les robots, caches et scripts.

**Redirections et méthodes.** Après un 301, 302 ou 303, les clients continuent avec un `GET` sans corps (pour 301 et
302, la norme voulait autre chose, mais les navigateurs ont toujours fait ainsi). Après un 307 ou un 308, ils renvoient
**la même requête** : même méthode, même corps.
""",
    "The body and what describes it": "Le corps et ce qui le décrit",
    """
The body is a sequence of bytes. The headers say what these bytes are and how many there are.

- **`Content-Type`**: `text/html; charset=utf-8`, `text/css`, `image/png`, `application/json`... The browser believes
  this header, not the end of the file name: a page sent as `text/plain` is shown as source code, and a style sheet
  that is not `text/css` is ignored. For a text, `charset` tells how the characters were turned into bytes: `é` is one
  byte in ISO 8859-1 and two in UTF-8.
- **`Content-Length`**: the size **in bytes**, not in characters:

```
$ printf %s 'déjà' | wc -c
6
$ printf %s 'déjà' | wc -m
4
```

- **`Transfer-Encoding: chunked`** replaces it when the size is not known at the start: the body comes in pieces, each
  one after its own size.

A size that is too small cuts the body, and what is left over is read as the beginning of the next message. A size that
is too large makes the other side wait for bytes that never come.

The answers to a `HEAD`, and the statuses 204 and 304, **never have a body**, even when `Content-Length` says how
large it would be: the client does not read one, and takes whatever comes for the next answer.
""": """
Le corps est une suite d'octets. Les en-têtes disent ce que sont ces octets et combien il y en a.

- **`Content-Type`** : `text/html; charset=utf-8`, `text/css`, `image/png`, `application/json`... Le navigateur croit
  cet en-tête, pas la fin du nom du fichier : une page envoyée en `text/plain` s'affiche comme du code source, et une
  feuille de style qui n'est pas en `text/css` est ignorée. Pour un texte, `charset` dit comment les caractères ont été
  transformés en octets : `é` occupe un octet en ISO 8859-1 et deux en UTF-8.
- **`Content-Length`** : la taille **en octets**, pas en caractères :

```
$ printf %s 'déjà' | wc -c
6
$ printf %s 'déjà' | wc -m
4
```

- **`Transfer-Encoding: chunked`** le remplace quand la taille n'est pas connue au départ : le corps arrive par
  morceaux, chacun précédé de sa propre taille.

Une taille trop petite coupe le corps, et ce qui dépasse est lu comme le début du message suivant. Une taille trop
grande fait attendre à l'autre côté des octets qui n'arriveront jamais.

Les réponses à un `HEAD`, et les statuts 204 et 304, **n'ont jamais de corps**, même quand `Content-Length` dit quelle
taille il aurait : le client n'en lit pas, et prend tout ce qui arrive pour la réponse suivante.
""",
    "One connection, several requests": "Une connexion, plusieurs requêtes",
    """
Opening a connection takes time, so HTTP/1.1 keeps it: after an answer, the next request goes through the same one. The
client can even send several requests at once; the answers come in the same order. This works only because each side
knows exactly where a message ends.

The header `Connection: close` says "this is my last request" (or "my last answer"): the server closes after it.

By hand, this is the difference between an `nc` that ends at once and one that seems to hang: without
`Connection: close`, the server waits politely for your next request.
""": """
Ouvrir une connexion prend du temps, alors HTTP/1.1 la garde : après une réponse, la requête suivante passe par la même.
Le client peut même envoyer plusieurs requêtes d'un coup ; les réponses arrivent dans le même ordre. Cela ne marche que
parce que chaque côté sait exactement où un message se termine.

L'en-tête `Connection: close` dit « ceci est ma dernière requête » (ou « ma dernière réponse ») : le serveur ferme
après.

À la main, c'est la différence entre un `nc` qui se termine aussitôt et un autre qui semble bloqué : sans
`Connection: close`, le serveur attend poliment votre prochaine requête.
""",
    "Addresses and forms": "Adresses et formulaires",
    """
```
http://www.example.org:8080/books/12?lang=en&page=2#notes
       host            port path     query          fragment: for the browser, never sent
```

An address holds ASCII only, and some characters have a role in it (`/ ? & = # % +` and the space). Everything else is
**percent-encoded**: each byte of the character in UTF-8 becomes `%` and two hexadecimal digits, `é` → `%C3%A9`,
`&` → `%26`, `%` → `%25`.

An HTML form sends its fields as `name=value`, joined with `&`, with one more rule: a space becomes `+`, and therefore a
real `+` becomes `%2B`.

| form | where the fields go |
|---|---|
| `method="get"` | after the `?` of the address: a search, a page that can be bookmarked |
| `method="post"` | in the body, with `Content-Type: application/x-www-form-urlencoded` |

```
$ python3 -c 'import sys, urllib.parse as u; print(u.quote_plus(sys.argv[1]))' 'déjà vu & co'
d%C3%A9j%C3%A0+vu+%26+co
```

`curl` does it too: `--data-urlencode 'title=déjà vu & co'`, once per field; with `-G` the fields go into the address.

**After a form.** When a page is the answer to a `POST`, reloading this page sends the `POST` again: a second message, a
second order. So a server does the work, then answers **303** with the address of a page to look at. The browser fetches
it with `GET`, and reloading is harmless.
""": """
```
http://www.example.org:8080/books/12?lang=en&page=2#notes
       hôte            port chemin   paramètres     fragment : pour le navigateur, jamais envoyé
```

Une adresse ne contient que de l'ASCII, et certains caractères y jouent un rôle (`/ ? & = # % +` et l'espace). Tout le
reste est **encodé avec des `%`** : chaque octet du caractère en UTF-8 devient `%` suivi de deux chiffres hexadécimaux,
`é` → `%C3%A9`, `&` → `%26`, `%` → `%25`.

Un formulaire HTML envoie ses champs sous la forme `nom=valeur`, reliés par des `&`, avec une règle de plus : un espace
devient `+`, et un vrai `+` devient donc `%2B`.

| formulaire | où vont les champs |
|---|---|
| `method="get"` | après le `?` de l'adresse : une recherche, une page que l'on peut mettre en favori |
| `method="post"` | dans le corps, avec `Content-Type: application/x-www-form-urlencoded` |

```
$ python3 -c 'import sys, urllib.parse as u; print(u.quote_plus(sys.argv[1]))' 'déjà vu & co'
d%C3%A9j%C3%A0+vu+%26+co
```

`curl` le fait aussi : `--data-urlencode 'title=déjà vu & co'`, une fois par champ ; avec `-G`, les champs vont dans
l'adresse.

**Après un formulaire.** Quand une page est la réponse à un `POST`, la recharger renvoie le `POST` : un second message,
une seconde commande. Un serveur fait donc le travail, puis répond **303** avec l'adresse d'une page à regarder. Le
navigateur la demande avec `GET`, et la recharger ne fait aucun mal.
""",
    "An API, curl and jq": "Une API, curl et jq",
    """
An API is a site for programs: the same HTTP, with JSON in place of pages. The usual shape is a **collection** and its
objects:

| request | effect |
|---|---|
| `GET /books` | the list; often with filters, `/books?lang=en` |
| `POST /books` | a new book: the server chooses its address and gives it in `Location` |
| `GET /books/12` | one book |
| `PUT /books/12` | replaces it by the body: **a field that you leave out is gone** |
| `PATCH /books/12` | changes some fields |
| `DELETE /books/12` | removes it |

The body of a `PATCH` may have several forms. With the type `application/merge-patch+json` it holds the fields to
change, and `null` removes a field.

JSON has types: `12` is a number, `"12"` a text. The order of the fields of an object means nothing.

**`curl`**:

| option | effect |
|---|---|
| `-v`, `-i` | shows the whole exchange (`>` sent, `<` received); the headers of the answer before its body |
| `-X PUT`, `-H 'Name: value'` | the method, one header |
| `--json TEXT` | sends JSON: `POST`, with the right `Content-Type` and `Accept` |
| `-d TEXT`, `--data-binary @file` | sends a body, by default as a form; the content of a file (`@-`: standard input) |
| `-o FILE`, `-w '%{http_code}'` | where the body goes; prints the status at the end |
| `-L` | follows the redirections |
| `-sS` | no progress bar, but still the errors |
| `-f` | a status 4xx or 5xx is an error: no body, exit status 22 |

**Without `-f`, `curl` ends with 0 after a 404 or a 500**: it got an answer. In a script this is seldom what you want.

**`jq`** reads and writes JSON:

```bash
jq '.[0].title' books.json                                 # one field; -r: without the quotes
jq '.[] | select(.pages > 300)' books.json                 # one object after the other
jq 'map({(.id): .title}) | add' books.json                 # [{"id": "a", ...}] becomes {"a": title, ...}
jq --arg id a7 '.[] | select(.id == $id)' books.json       # a variable of the shell, as a text
jq -n --argjson one '{"a": 1}' '$one | keys, del(.a)'      # a variable that holds JSON; keys: the names, sorted
```

`==` compares whole objects, whatever the order of their fields. Never build JSON by gluing texts: one quote in a title,
and it is broken.

**A script that notices errors** begins with `set -euo pipefail`: it stops at the first command that fails, at a
variable that does not exist, and when any command of a pipe fails.
""": """
Une API est un site pour les programmes : le même HTTP, avec du JSON à la place des pages. La forme habituelle est une
**collection** et ses objets :

| requête | effet |
|---|---|
| `GET /books` | la liste ; souvent avec des filtres, `/books?lang=en` |
| `POST /books` | un nouveau livre : le serveur choisit son adresse et la donne dans `Location` |
| `GET /books/12` | un livre |
| `PUT /books/12` | le remplace par le corps : **un champ que vous oubliez disparaît** |
| `PATCH /books/12` | change quelques champs |
| `DELETE /books/12` | le supprime |

Le corps d'un `PATCH` peut prendre plusieurs formes. Avec le type `application/merge-patch+json`, il contient les champs
à changer, et `null` supprime un champ.

JSON a des types : `12` est un nombre, `"12"` un texte. L'ordre des champs d'un objet ne veut rien dire.

**`curl`** :

| option | effet |
|---|---|
| `-v`, `-i` | montre tout l'échange (`>` envoyé, `<` reçu) ; les en-têtes de la réponse avant son corps |
| `-X PUT`, `-H 'Nom: valeur'` | la méthode, un en-tête |
| `--json TEXTE` | envoie du JSON : `POST`, avec les bons `Content-Type` et `Accept` |
| `-d TEXTE`, `--data-binary @fichier` | envoie un corps, par défaut comme un formulaire ; le contenu d'un fichier (`@-` : l'entrée standard) |
| `-o FICHIER`, `-w '%{http_code}'` | où va le corps ; affiche le statut à la fin |
| `-L` | suit les redirections |
| `-sS` | pas de barre de progression, mais toujours les erreurs |
| `-f` | un statut 4xx ou 5xx est une erreur : pas de corps, code de retour 22 |

**Sans `-f`, `curl` se termine par 0 après un 404 ou un 500** : il a eu une réponse. Dans un script, c'est rarement ce
que vous voulez.

**`jq`** lit et écrit du JSON :

```bash
jq '.[0].title' books.json                                 # un champ ; -r : sans les guillemets
jq '.[] | select(.pages > 300)' books.json                 # un objet après l'autre
jq 'map({(.id): .title}) | add' books.json                 # [{"id": "a", ...}] devient {"a": title, ...}
jq --arg id a7 '.[] | select(.id == $id)' books.json       # une variable du shell, comme texte
jq -n --argjson one '{"a": 1}' '$one | keys, del(.a)'      # une variable qui contient du JSON ; keys : les noms, triés
```

`==` compare des objets entiers, quel que soit l'ordre de leurs champs. Ne fabriquez jamais du JSON en collant des
textes : un guillemet dans un titre, et tout est cassé.

**Un script qui remarque les erreurs** commence par `set -euo pipefail` : il s'arrête à la première commande qui échoue,
à une variable qui n'existe pas, et quand une commande quelconque d'un tube échoue.
""",
    "Cookies and sessions": "Cookies et sessions",
    """
A cookie is a small text that a server gives to a browser and that the browser brings back with each later request:

```
Set-Cookie: id=x7Kq...; Path=/; Max-Age=600; HttpOnly; SameSite=Lax         in an answer
Cookie: id=x7Kq...                                                          in the requests that follow
```

| attribute | meaning |
|---|---|
| `Path=/` | for which addresses. Without it: those beside the page that set the cookie, `/shop/login` → `/shop` |
| `Max-Age=600` | its life in seconds. Without it: until the browser is closed. 0: forget it now |
| `HttpOnly` | the scripts of the pages cannot read it: a script injected in a page cannot steal it |
| `Secure` | only over HTTPS. On a real site, always |
| `SameSite=Lax` | not sent with a `POST` that comes from another site, but sent when the visitor follows a link |
| `SameSite=Strict` | never sent with a request that comes from another site |
| `SameSite=None` | always sent; `Secure` is then compulsory |

To remove a cookie, send it again with the **same name and the same `Path`**, and `Max-Age=0`.

**A session.** At the sign-in the server draws a long random name, remembers whose it is, and puts only this name in the
cookie:

```python
name = secrets.token_urlsafe(32)        # 256 bits; not random.random(), a counter or the time
```

- The cookie comes from the browser: its owner can write anything in it. `user=anna` proves nothing.
- Who knows the name of the session **is** the member. It must not be guessed, and it does not tell who the member is.
- Signing out must close the session **on the server**. To remove the cookie of one browser does nothing against a copy.
- One member may have several sessions, one per device.

With `curl`: `-c jar` writes the cookies in a file, `-b jar` sends them.
""": """
Un cookie est un petit texte qu'un serveur donne à un navigateur, et que le navigateur rapporte à chaque requête
suivante :

```
Set-Cookie: id=x7Kq...; Path=/; Max-Age=600; HttpOnly; SameSite=Lax         dans une réponse
Cookie: id=x7Kq...                                                          dans les requêtes qui suivent
```

| attribut | sens |
|---|---|
| `Path=/` | pour quelles adresses. Sans lui : celles voisines de la page qui a posé le cookie, `/shop/login` → `/shop` |
| `Max-Age=600` | sa durée de vie en secondes. Sans lui : jusqu'à la fermeture du navigateur. 0 : oublie-le maintenant |
| `HttpOnly` | les scripts des pages ne peuvent pas le lire : un script injecté dans une page ne peut pas le voler |
| `Secure` | seulement par HTTPS. Sur un vrai site, toujours |
| `SameSite=Lax` | absent d'un `POST` qui vient d'un autre site, mais envoyé quand le visiteur suit un lien |
| `SameSite=Strict` | jamais envoyé avec une requête qui vient d'un autre site |
| `SameSite=None` | toujours envoyé ; `Secure` est alors obligatoire |

Pour supprimer un cookie, renvoyez-le avec **le même nom et le même `Path`**, et `Max-Age=0`.

**Une session.** Quand un membre se connecte, le serveur tire au sort un long nom, retient à qui il appartient, et ne
met que ce nom dans le cookie :

```python
name = secrets.token_urlsafe(32)        # 256 bits ; pas random.random(), ni un compteur, ni l'heure
```

- Le cookie vient du navigateur : son propriétaire peut y écrire n'importe quoi. `user=anna` ne prouve rien.
- Qui connaît le nom de la session **est** le membre. On ne doit pas pouvoir le deviner, et il ne dit pas qui est le
  membre.
- Se déconnecter doit fermer la session **sur le serveur**. Supprimer le cookie d'un navigateur ne fait rien contre une
  copie.
- Un membre peut avoir plusieurs sessions, une par appareil.

Avec `curl` : `-c jar` écrit les cookies dans un fichier, `-b jar` les envoie.
""",
    "Who is asking: Basic and tokens": "Qui demande : Basic et jetons",
    """
A program has no sign-in page. It shows who it is in each request, in the header `Authorization`, which begins with the
name of a scheme:

```
Authorization: Basic YW5uYTpvcGVuOnNlc2FtZQ==
Authorization: Bearer 3nQx0vJt...
```

- **Basic**: `login:password` in base64. This is an encoding, not a cipher: anybody can read it, so HTTPS is
  compulsory. The **first** colon separates; a password may hold others: here `anna` and `open:sesame`. The header may
  hold anything, also something that is not base64.
- **Bearer**: a **token**, a random text that the server gave earlier. It is good for some time, it can be cancelled,
  and the password does not travel with each request. Like a session, the server must remember whose it is and until
  when.

The name of the scheme may be written in any case (`bearer`).

| status | meaning |
|---|---|
| **401** | no proof, or not a good one |
| **403** | the proof is good, but this person may not do that; to show it again is useless |

A 401 must say which proof is wanted, in the header `WWW-Authenticate`: `Basic realm="staff"` (a browser then opens its
password window), or `Bearer`.

`curl -u login:password` sends Basic; `curl --oauth2-bearer TOKEN` or `-H 'Authorization: Bearer TOKEN'` a token.
""": """
Un programme n'a pas de page de connexion. Il montre qui il est dans chaque requête, dans l'en-tête `Authorization`, qui
commence par le nom d'un schéma :

```
Authorization: Basic YW5uYTpvcGVuOnNlc2FtZQ==
Authorization: Bearer 3nQx0vJt...
```

- **Basic** : `login:motdepasse` en base64. C'est un encodage, pas un chiffrement : tout le monde peut le lire, HTTPS
  est donc obligatoire. C'est le **premier** deux-points qui sépare ; un mot de passe peut en contenir d'autres : ici
  `anna` et `open:sesame`. L'en-tête peut contenir n'importe quoi, y compris quelque chose qui n'est pas du base64.
- **Bearer** : un **jeton**, un texte aléatoire que le serveur a donné auparavant. Il est valable un certain temps, il
  peut être annulé, et le mot de passe ne voyage pas avec chaque requête. Comme pour une session, le serveur doit
  retenir à qui il appartient et jusqu'à quand.

Le nom du schéma peut s'écrire dans n'importe quelle casse (`bearer`).

| statut | sens |
|---|---|
| **401** | pas de preuve, ou une mauvaise |
| **403** | la preuve est bonne, mais cette personne n'a pas ce droit ; la montrer de nouveau est inutile |

Un 401 doit dire quelle preuve est demandée, dans l'en-tête `WWW-Authenticate` : `Basic realm="staff"` (un navigateur
ouvre alors sa fenêtre de mot de passe), ou `Bearer`.

`curl -u login:motdepasse` envoie Basic ; `curl --oauth2-bearer JETON` ou `-H 'Authorization: Bearer JETON'` un jeton.
""",
    "Caches": "Les caches",
    """
Browsers keep the answers they receive, and so do the machines in front of large sites, which serve the same copy to
everybody. The server decides what they may do, with `Cache-Control`:

| value | what a cache may do |
|---|---|
| `max-age=60` | use its copy for 60 seconds **without asking** |
| `no-cache` | keep a copy, but **ask before each use** whether it is still good. (The name is misleading.) |
| `no-store` | keep nothing |
| `private` | only the browser of this person may keep it, not a cache that serves other people |
| `public` | everybody may keep it |
| `immutable` | the content will never change: do not even ask when the page is reloaded |

Without this header, a cache guesses, and pages stay old for no visible reason.

**Asking whether a copy is still good.** Each version of a document has a label, the **ETag**: any text between double
quotes, different as soon as the content is.

```
GET /timetable                             200, ETag: "v7", Cache-Control: no-cache, and the document
GET /timetable                             304, ETag: "v7", and no body: your copy is good
If-None-Match: "v7"
GET /timetable                             200, ETag: "v8" and the new document
If-None-Match: "v7"
```

`If-None-Match` may name several versions, `"v6", "v7"`, or `*` for any. A cache may write `W/"v7"` (a *weak* label):
for this comparison it is the same as `"v7"`.

**The usual recipe.** The page itself: ask each time. Its scripts and images: a name that changes with the content
(`/style.5f2c.css`), kept for a year. A new version of the page names new files, and nobody ever sees an old one.

**The same label protects a change.** Two people read version 7 and both change it: the second one erases the work of
the first. With `If-Match: "v7"` a `PUT` is done only if the document still is version 7; otherwise **412**. A server
that wants this protection from everybody answers **428** when the header is missing.

With `curl`, `--etag-save FILE` writes the ETag of the answer in a file, `--etag-compare FILE` sends it back as
`If-None-Match`; the body of a 304 is empty and `-o` leaves its file as it was. An error page, however, is written like
any other body unless you ask for `-f`; and a download may be cut in the middle (exit status 18). A careful script
downloads **beside** the file, and moves the result when all went well.
""": """
Les navigateurs gardent les réponses qu'ils reçoivent, et les machines placées devant les grands sites aussi, qui
servent la même copie à tout le monde. C'est le serveur qui décide de ce qu'ils peuvent faire, avec `Cache-Control` :

| valeur | ce qu'un cache peut faire |
|---|---|
| `max-age=60` | utiliser sa copie pendant 60 secondes **sans demander** |
| `no-cache` | garder une copie, mais **demander avant chaque usage** si elle est encore bonne. (Le nom est trompeur.) |
| `no-store` | ne rien garder |
| `private` | seul le navigateur de cette personne peut la garder, pas un cache qui sert d'autres gens |
| `public` | tout le monde peut la garder |
| `immutable` | le contenu ne changera jamais : ne demandez même pas quand la page est rechargée |

Sans cet en-tête, un cache devine, et des pages restent anciennes sans raison visible.

**Demander si une copie est encore bonne.** Chaque version d'un document a une étiquette, l'**ETag** : un texte
quelconque entre guillemets doubles, différent dès que le contenu l'est.

```
GET /timetable                             200, ETag: "v7", Cache-Control: no-cache, et le document
GET /timetable                             304, ETag: "v7", et pas de corps : votre copie est bonne
If-None-Match: "v7"
GET /timetable                             200, ETag: "v8" et le nouveau document
If-None-Match: "v7"
```

`If-None-Match` peut citer plusieurs versions, `"v6", "v7"`, ou `*` pour n'importe laquelle. Un cache peut écrire
`W/"v7"` (une étiquette *faible*) : pour cette comparaison, c'est la même que `"v7"`.

**La recette habituelle.** La page elle-même : demander à chaque fois. Ses scripts et ses images : un nom qui change
avec le contenu (`/style.5f2c.css`), gardé un an. Une nouvelle version de la page cite de nouveaux fichiers, et personne
n'en voit jamais un ancien.

**La même étiquette protège une modification.** Deux personnes lisent la version 7 et la modifient toutes les deux : la
seconde efface le travail de la première. Avec `If-Match: "v7"`, un `PUT` n'est fait que si le document est toujours en
version 7 ; sinon **412**. Un serveur qui exige cette protection de tout le monde répond **428** quand l'en-tête manque.

Avec `curl`, `--etag-save FICHIER` écrit l'ETag de la réponse dans un fichier, `--etag-compare FICHIER` le renvoie dans
`If-None-Match` ; le corps d'un 304 est vide et `-o` laisse son fichier tel qu'il était. Une page d'erreur, en revanche,
est écrite comme n'importe quel corps, sauf si vous demandez `-f` ; et un téléchargement peut être coupé au milieu (code
de retour 18). Un script prudent télécharge **à côté** du fichier, et déplace le résultat quand tout s'est bien passé.
""",
    "Pages of another site: origins and CORS": "Les pages d'un autre site : origines et CORS",
    """
An **origin** is a scheme, a host and a port. `http://a.example.org`, `https://a.example.org`, `http://b.example.org`
and `http://a.example.org:8080` are four different ones.

The scripts of a page may send requests anywhere, but the browser lets them **read** the answer only when it comes from
the origin of the page. Otherwise any page you open could read your mail: your browser would send your cookies along. To
let others read, the server says so in its answers. This is **CORS**, *cross-origin resource sharing*.

```
GET /prices                                               the browser adds the origin of the page;
Origin: http://a.example.org                              the script cannot change it

HTTP/1.1 200 OK
Access-Control-Allow-Origin: http://a.example.org         this origin may read
```

| header of the answer | meaning |
|---|---|
| `Access-Control-Allow-Origin` | the origin that may read: the one of the request, one only; or `*`, everybody |
| `Access-Control-Allow-Credentials: true` | also when the page sent the cookies. `*` is then refused |
| `Access-Control-Expose-Headers` | the headers that the script may read, beside a few usual ones like `Content-Type` |

**The question before.** For a request that an HTML form could not send, the browser first asks: a method other than
`GET`, `HEAD` and `POST`, a `Content-Type` such as `application/json`, or any header of the page's own.

```
OPTIONS /prices/12
Origin: http://a.example.org
Access-Control-Request-Method: PATCH
Access-Control-Request-Headers: x-reason

HTTP/1.1 204 No Content
Access-Control-Allow-Origin: http://a.example.org
Access-Control-Allow-Methods: GET, PATCH
Access-Control-Allow-Headers: X-Reason
Access-Control-Max-Age: 600                               do not ask again for ten minutes
```

If the answer is not a 2xx, or does not allow the method and every header, the real request is **never sent**. If it is
sent, its answer needs `Access-Control-Allow-Origin` again. The question itself carries no cookie.

**The usual mistakes.**

- Copying the origin of the request into the answer without looking at it: every site of the world is allowed.
- Comparing only the beginning or a part: `http://a.example.org.evil.test` begins like the right one, and
  `http://eviltest-a.example.org` ends like it. Compare the whole text with a list.
- Forgetting the errors: the script of the page cannot read a 404 without these headers either, and shows a CORS error
  that hides the real one.
- Forgetting the caches: when the answer depends on a header of the request, it must say so, in **every** answer, with
  `Vary: Origin`. Otherwise a cache gives one site the answer that was made for another.

CORS protects the visitors of a site, in their browsers. It does not protect the API: `curl` does not know it.
""": """
Une **origine** est un schéma, un hôte et un port. `http://a.example.org`, `https://a.example.org`,
`http://b.example.org` et `http://a.example.org:8080` en sont quatre différentes.

Les scripts d'une page peuvent envoyer des requêtes n'importe où, mais le navigateur ne les laisse **lire** la réponse
que si elle vient de l'origine de la page. Sinon, toute page que vous ouvrez pourrait lire votre courrier : votre
navigateur enverrait vos cookies avec la requête. Pour en laisser lire d'autres, le serveur le dit dans ses réponses.
C'est **CORS**, *cross-origin resource sharing*.

```
GET /prices                                               le navigateur ajoute l'origine de la page ;
Origin: http://a.example.org                              le script ne peut pas la changer

HTTP/1.1 200 OK
Access-Control-Allow-Origin: http://a.example.org         cette origine peut lire
```

| en-tête de la réponse | sens |
|---|---|
| `Access-Control-Allow-Origin` | l'origine qui peut lire : celle de la requête, une seule ; ou `*`, tout le monde |
| `Access-Control-Allow-Credentials: true` | même quand la page a envoyé les cookies. `*` est alors refusé |
| `Access-Control-Expose-Headers` | les en-têtes que le script peut lire, en plus de quelques-uns courants comme `Content-Type` |

**La question préalable.** Pour une requête qu'un formulaire HTML ne pourrait pas envoyer, le navigateur demande
d'abord : une méthode autre que `GET`, `HEAD` et `POST`, un `Content-Type` comme `application/json`, ou un en-tête
quelconque propre à la page.

```
OPTIONS /prices/12
Origin: http://a.example.org
Access-Control-Request-Method: PATCH
Access-Control-Request-Headers: x-reason

HTTP/1.1 204 No Content
Access-Control-Allow-Origin: http://a.example.org
Access-Control-Allow-Methods: GET, PATCH
Access-Control-Allow-Headers: X-Reason
Access-Control-Max-Age: 600                               ne pas redemander pendant dix minutes
```

Si la réponse n'est pas un 2xx, ou n'autorise pas la méthode et chacun des en-têtes, la vraie requête n'est **jamais
envoyée**. Si elle l'est, sa réponse a encore besoin de `Access-Control-Allow-Origin`. La question elle-même ne porte
aucun cookie.

**Les erreurs habituelles.**

- Recopier l'origine de la requête dans la réponse sans la regarder : tous les sites du monde sont autorisés.
- Ne comparer que le début ou un morceau : `http://a.example.org.evil.test` commence comme la bonne, et
  `http://eviltest-a.example.org` finit comme elle. Comparez le texte entier avec une liste.
- Oublier les erreurs : sans ces en-têtes, le script de la page ne peut pas lire un 404 non plus, et affiche une erreur
  CORS qui cache la vraie.
- Oublier les caches : quand la réponse dépend d'un en-tête de la requête, elle doit le dire, dans **chaque** réponse,
  avec `Vary: Origin`. Sinon, un cache donne à un site la réponse faite pour un autre.

CORS protège les visiteurs d'un site, dans leur navigateur. Il ne protège pas l'API : `curl` ne le connaît pas.
""",
    "A client that copes": "Un client robuste",
    """
Servers are restarted, networks lose answers. A client that never ends, or that asks a tired server ten times per
second, makes things worse. Four questions:

**How long do I wait?** Always give a time-out. Without one, Python waits for ever.

**Can I ask again?** It depends on what went wrong and on the method:

| what happened | ask again? |
|---|---|
| 4xx | no: the same request will be refused again |
| 429, or 503 with `Retry-After` | yes, after the time that this header gives (seconds, or a date) |
| 5xx, no connection, silence, an answer that is cut | yes, if the request is idempotent |

**When?** After a delay that **doubles** each time: 0.2 s, 0.4 s, 0.8 s... A server that comes back must not find all
its clients at the door in the same second; real clients also add a random part. After some tries, give up and say so.

**And a `POST`?** When the answer is lost, nobody knows whether the order was taken: asked again, it might be taken
twice. The client can give its request a name, a random one, drawn once, in a header `Idempotency-Key`. The server
remembers the names it has seen, and gives the first answer again. Many payment APIs work this way.

**In Python**, `urllib.request` raises an exception for everything that is not a good answer:

| exception | meaning |
|---|---|
| `urllib.error.HTTPError` | an answer with the status 4xx or 5xx: `error.code`, `error.headers` |
| `urllib.error.URLError` | no answer: no such name, connection refused |
| `TimeoutError`, `ConnectionError` | silence, or a connection lost while reading |
| `http.client.HTTPException` | what came is not a whole answer, for example `IncompleteRead` |

The first three families are `OSError`; `HTTPError` must be caught before them. **`IncompleteRead` is not an
`OSError`**.

**Lists in pages.** A long list comes in pieces, and each piece says where the next one is:

```
Link: </books?page=1>; rel="first", </books?page=3>; rel="next"
```

There may be several links, and only their `rel` says which is which. The address may be relative:
`urllib.parse.urljoin(address_of_this_page, link)` completes it. Follow the links; do not compute the addresses, the
server may change them.
""": """
Les serveurs redémarrent, les réseaux perdent des réponses. Un client qui ne se termine jamais, ou qui interroge un
serveur fatigué dix fois par seconde, aggrave les choses. Quatre questions :

**Combien de temps attendre ?** Donnez toujours un délai d'attente. Sans lui, Python attend indéfiniment.

**Peut-on redemander ?** Cela dépend de ce qui s'est mal passé et de la méthode :

| ce qui s'est passé | redemander ? |
|---|---|
| 4xx | non : la même requête sera encore refusée |
| 429, ou 503 avec `Retry-After` | oui, après le temps que donne cet en-tête (des secondes, ou une date) |
| 5xx, pas de connexion, un silence, une réponse coupée | oui, si la requête est idempotente |

**Quand ?** Après un délai qui **double** à chaque fois : 0,2 s, 0,4 s, 0,8 s... Un serveur qui revient ne doit pas
trouver tous ses clients à la porte dans la même seconde ; les vrais clients ajoutent aussi une part de hasard. Après
quelques essais, abandonnez et dites-le.

**Et un `POST` ?** Quand la réponse se perd, personne ne sait si la commande a été prise : redemandée, elle pourrait
l'être deux fois. Le client peut donner un nom à sa requête, un nom aléatoire, tiré une seule fois, dans un en-tête
`Idempotency-Key`. Le serveur retient les noms qu'il a vus, et redonne la première réponse. Beaucoup d'API de paiement
fonctionnent ainsi.

**En Python**, `urllib.request` lève une exception pour tout ce qui n'est pas une bonne réponse :

| exception | sens |
|---|---|
| `urllib.error.HTTPError` | une réponse de statut 4xx ou 5xx : `error.code`, `error.headers` |
| `urllib.error.URLError` | pas de réponse : nom inconnu, connexion refusée |
| `TimeoutError`, `ConnectionError` | un silence, ou une connexion perdue pendant la lecture |
| `http.client.HTTPException` | ce qui est arrivé n'est pas une réponse entière, par exemple `IncompleteRead` |

Les trois premières familles sont des `OSError` ; `HTTPError` doit être attrapée avant elles. **`IncompleteRead` n'est
pas une `OSError`**.

**Les listes en pages.** Une longue liste arrive par morceaux, et chaque morceau dit où se trouve le suivant :

```
Link: </books?page=1>; rel="first", </books?page=3>; rel="next"
```

Il peut y avoir plusieurs liens, et seul leur `rel` dit lequel est lequel. L'adresse peut être relative :
`urllib.parse.urljoin(adresse_de_cette_page, lien)` la complète. Suivez les liens ; ne calculez pas les adresses, le
serveur peut les changer.
""",
    "Looking at an exchange": "Observer un échange",
    """
| tool | what it shows |
|---|---|
| `curl -v URL` | your request and the answer |
| `nc -l -p 9000` | what a client sends: point the client at this port, and read. It gets no answer |
| `nc HOST PORT` | what a server really sends, to the byte; `od -c` shows each one |
| `tcpdump -n -A -i any 'tcp port 80'` | the exchanges of two programs that you do not control |
| F12 in Firefox | *Network*: every request of a page, with its headers; *Console*: the reasons of a CORS refusal |

When a program does not work, find first **which side is wrong**: read the request, then the answer. The code comes
after.
""": """
| outil | ce qu'il montre |
|---|---|
| `curl -v URL` | votre requête et la réponse |
| `nc -l -p 9000` | ce qu'envoie un client : dirigez-le vers ce port, et lisez. Il n'obtient pas de réponse |
| `nc HÔTE PORT` | ce qu'un serveur envoie vraiment, à l'octet près ; `od -c` montre chacun d'eux |
| `tcpdump -n -A -i any 'tcp port 80'` | les échanges de deux programmes que vous ne maîtrisez pas |
| F12 dans Firefox | *Network* : toutes les requêtes d'une page, avec leurs en-têtes ; *Console* : les raisons d'un refus CORS |

Quand un programme ne marche pas, cherchez d'abord **quel côté a tort** : lisez la requête, puis la réponse. Le code
vient après.
""",
    "Bonus: WebSocket": "Bonus : WebSocket",
    """
With HTTP the server speaks only when it is asked. A **WebSocket** starts as an HTTP request, then the same connection
becomes a conversation where both sides speak when they want.

```
GET /game HTTP/1.1                                        HTTP/1.1 101 Switching Protocols
Host: www.example.org                                     Upgrade: websocket
Upgrade: websocket                                        Connection: Upgrade
Connection: Upgrade                                       Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
```

`Sec-WebSocket-Accept` proves that the server understood: the key (the text, as it is) followed by
`258EAFA5-E914-47DA-95CA-C5AB0DC85B11`, then the SHA-1 of this, its 20 bytes in base64.

After the empty line come **frames**:

```
byte 1     0x80 + kind      0x80: the message ends with this frame. Kind: 1 text, 8 close, 9 ping, 10 pong
byte 2     0x80 + size      0x80: the content is masked. Size: 0 to 125; 126: the real size is in the next 2 bytes;
                            127: in the next 8 bytes. The first byte is the heaviest one (big endian)
4 bytes    the mask         only if there is one
           the content      byte number i was combined (exclusive or, ^) with byte i % 4 of the mask
```

The text `Hello` from a server: `81 05 48 65 6c 6c 6f`; from a client: `81 85 37 fa 21 3d 7f 9f 4d 51 58`.

- A client **always** masks, a server **never** does. The other side must close the connection otherwise; some browsers
  let it pass.
- To a *ping*, a *pong* with the same content. To a *close*, a *close*; then the server ends the connection.
- In a page: `new WebSocket("ws://www.example.org/game")`. The rules of CORS **do not apply** here: a page of any site
  may open it, and the cookies come along. A server with members must look at the header `Origin` itself.
""": """
Avec HTTP, le serveur ne parle que si on l'interroge. Un **WebSocket** commence comme une requête HTTP, puis la même
connexion devient une conversation où les deux côtés parlent quand ils veulent.

```
GET /game HTTP/1.1                                        HTTP/1.1 101 Switching Protocols
Host: www.example.org                                     Upgrade: websocket
Upgrade: websocket                                        Connection: Upgrade
Connection: Upgrade                                       Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
```

`Sec-WebSocket-Accept` prouve que le serveur a compris : la clé (le texte, tel quel) suivie de
`258EAFA5-E914-47DA-95CA-C5AB0DC85B11`, puis le SHA-1 du tout, ses 20 octets en base64.

Après la ligne vide viennent des **trames** :

```
octet 1    0x80 + genre     0x80 : le message se termine avec cette trame. Genre : 1 texte, 8 close, 9 ping, 10 pong
octet 2    0x80 + taille    0x80 : le contenu est masqué. Taille : de 0 à 125 ; 126 : la vraie taille est dans les
                            2 octets suivants ; 127 : dans les 8 suivants. L'octet de poids fort d'abord (big endian)
4 octets   le masque        seulement s'il y en a un
           le contenu       l'octet numéro i a été combiné (ou exclusif, ^) avec l'octet i % 4 du masque
```

Le texte `Hello` venant d'un serveur : `81 05 48 65 6c 6c 6f` ; venant d'un client :
`81 85 37 fa 21 3d 7f 9f 4d 51 58`.

- Un client masque **toujours**, un serveur **jamais**. Sinon, l'autre côté doit fermer la connexion ; certains
  navigateurs laissent passer.
- À un *ping*, un *pong* de même contenu. À un *close*, un *close* ; puis le serveur met fin à la connexion.
- Dans une page : `new WebSocket("ws://www.example.org/game")`. Les règles de CORS **ne s'appliquent pas** ici : une
  page de n'importe quel site peut l'ouvrir, et les cookies l'accompagnent. Un serveur qui a des membres doit regarder
  lui-même l'en-tête `Origin`.
""",
    "Bonus: a file in several times": "Bonus : un fichier en plusieurs fois",
    """
A download that stops at 90 % should not start again from the beginning, and a video player wants minute 40 only.

```
GET /film                                  206 Partial Content
Range: bytes=1000-1999                     Content-Range: bytes 1000-1999/48000
                                           Content-Length: 1000
```

- The first byte is number 0, and **both ends are included**: `bytes=0-0` is one byte.
- `bytes=1000-`: from there to the end. `bytes=-500`: the last 500. A last number beyond the end means the end.
- A first number beyond the end: **416** with `Content-Range: bytes */48000`, which tells the size.
- A server may always ignore `Range` and send 200 with everything; `Accept-Ranges: bytes` says that it does not.
- **`If-Range: "v7"`**: "this part if the file still is version 7, otherwise the whole new one". Without it, half of the
  old file would be glued to half of the new one.

`curl -r 0-99 URL` asks for a range, `curl -C - -O URL` goes on with a file that was cut.
""": """
Un téléchargement qui s'arrête à 90 % ne devrait pas reprendre au début, et un lecteur vidéo ne veut que la minute 40.

```
GET /film                                  206 Partial Content
Range: bytes=1000-1999                     Content-Range: bytes 1000-1999/48000
                                           Content-Length: 1000
```

- Le premier octet porte le numéro 0, et **les deux bouts sont compris** : `bytes=0-0`, c'est un octet.
- `bytes=1000-` : de là jusqu'à la fin. `bytes=-500` : les 500 derniers. Un dernier numéro au-delà de la fin veut dire
  la fin.
- Un premier numéro au-delà de la fin : **416** avec `Content-Range: bytes */48000`, qui dit la taille.
- Un serveur peut toujours ignorer `Range` et envoyer 200 avec tout le fichier ; `Accept-Ranges: bytes` dit qu'il ne
  l'ignore pas.
- **`If-Range: "v7"`** : « ce morceau si le fichier est toujours en version 7, sinon le nouveau en entier ». Sans lui,
  une moitié de l'ancien fichier serait collée à une moitié du nouveau.

`curl -r 0-99 URL` demande un intervalle, `curl -C - -O URL` continue un fichier qui a été coupé.
""",
    "Bonus: news as they come": "Bonus : des nouvelles au fil de l'eau",
    """
When only the server has something to say, a WebSocket is too much. With *server-sent events* the answer to a `GET`
simply never ends: its type is `text/event-stream`, and the server adds a few lines each time something happens.

```
id: 41
data: the train leaves at 9:12

id: 42
data: platform 3
data: at the end of the hall

```

- An **empty line** ends each event. Several `data:` lines make one text of several lines.
- In a page, `new EventSource("/trains")` calls a function for each event. For another site, the rules of CORS apply.
- When the connection is lost, the browser comes back by itself after some seconds, with the header
  `Last-Event-ID: 42`. The server sends what came after this number, and nothing is lost.
- Each event must leave at once: no buffer, no compression that waits for more. `curl -N URL` shows them as they come.

In Python, a function with `yield` is a *generator*: it gives one piece, and goes on from there when the next one is
wanted. `threading.Condition` lets it sleep until another thread says that something has changed.
""": """
Quand seul le serveur a quelque chose à dire, un WebSocket est de trop. Avec les *server-sent events*, la réponse à un
`GET` ne se termine tout simplement jamais : son type est `text/event-stream`, et le serveur ajoute quelques lignes
chaque fois qu'il se passe quelque chose.

```
id: 41
data: the train leaves at 9:12

id: 42
data: platform 3
data: at the end of the hall

```

- Une **ligne vide** termine chaque événement. Plusieurs lignes `data:` font un seul texte de plusieurs lignes.
- Dans une page, `new EventSource("/trains")` appelle une fonction à chaque événement. Pour un autre site, les règles de
  CORS s'appliquent.
- Quand la connexion se perd, le navigateur revient de lui-même après quelques secondes, avec l'en-tête
  `Last-Event-ID: 42`. Le serveur envoie ce qui est venu après ce numéro, et rien n'est perdu.
- Chaque événement doit partir aussitôt : pas de tampon, pas de compression qui attend la suite. `curl -N URL` les
  montre à mesure qu'ils arrivent.

En Python, une fonction avec `yield` est un *générateur* : elle donne un morceau, et repart de là quand on lui demande
le suivant. `threading.Condition` la laisse dormir jusqu'à ce qu'un autre thread dise que quelque chose a changé.
""",
    "Bonus: one address, several forms": "Bonus : une adresse, plusieurs formes",
    """
The same address may exist in several languages, or compressed. The client says what it prefers, the server chooses and
says what it chose:

| the client | the server |
|---|---|
| `Accept-Language: nl-BE, nl;q=0.9, sv;q=0.5` | `Content-Language: nl` |
| `Accept-Encoding: br, gzip;q=0.8` | `Content-Encoding: gzip` |

- `q` goes from 0 to 1 and says how much the client likes it; 1 when it is not written. **`q=0` means no.** The order of
  the list says nothing, `q` does.
- `nl-BE` is Dutch as in Belgium: a server that has only `nl` gives `nl`.
- `*` stands for everything else.
- Nothing suits? For a language, the usual answer is a default one, not an error.
- A body that is compressed without the client having accepted it cannot be read.
- `Content-Length` is the size of what is sent, thus after the compression.
- The answer depends on headers of the request: `Vary` must name them, or a cache gives a Dutch page to everybody.

`curl --compressed` accepts what it can decompress, and shows the result; `curl -H 'Accept-Encoding: gzip' -i` shows the
headers and, in place of the text, compressed bytes.
""": """
Une même adresse peut exister en plusieurs langues, ou compressée. Le client dit ce qu'il préfère, le serveur choisit et
dit ce qu'il a choisi :

| le client | le serveur |
|---|---|
| `Accept-Language: nl-BE, nl;q=0.9, sv;q=0.5` | `Content-Language: nl` |
| `Accept-Encoding: br, gzip;q=0.8` | `Content-Encoding: gzip` |

- `q` va de 0 à 1 et dit à quel point le client l'apprécie ; 1 quand il n'est pas écrit. **`q=0` veut dire non.**
  L'ordre de la liste ne dit rien, c'est `q` qui compte.
- `nl-BE` est le néerlandais de Belgique : un serveur qui n'a que `nl` donne `nl`.
- `*` représente tout le reste.
- Rien ne convient ? Pour une langue, la réponse habituelle est une langue par défaut, pas une erreur.
- Un corps compressé sans que le client l'ait accepté est illisible.
- `Content-Length` est la taille de ce qui est envoyé, donc après la compression.
- La réponse dépend d'en-têtes de la requête : `Vary` doit les nommer, sinon un cache donne une page en néerlandais à
  tout le monde.

`curl --compressed` accepte ce qu'il sait décompresser, et montre le résultat ; `curl -H 'Accept-Encoding: gzip' -i`
montre les en-têtes et, à la place du texte, des octets compressés.
""",
    "Part 1: solution (the three requests, the words of the trail)": "Partie 1 : solution (les trois requêtes, les mots de la piste)",
    "Part 2: solution (the API, sync.sh)": "Partie 2 : solution (l'API, sync.sh)",
    "Part 3: solution (members.py, gate.py)": "Partie 3 : solution (members.py, gate.py)",
    "Part 4: solution (fresh.sh, cached.py)": "Partie 4 : solution (fresh.sh, cached.py)",
    "Part 5: solution (cors.py)": "Partie 5 : solution (cors.py)",
    "Part 6: solution (harvest.py, order.py)": "Partie 6 : solution (harvest.py, order.py)",
    "Part 7: solution (the three programs repaired)": "Partie 7 : solution (les trois programmes réparés)",
    "Bonus: solution (ws.py)": "Bonus : solution (ws.py)",
    "Bonus: solution (ranges.py)": "Bonus : solution (ranges.py)",
    "Bonus: solution (events.py)": "Bonus : solution (events.py)",
    "Bonus: solution (speak.py)": "Bonus : solution (speak.py)",
    "Every part and every bonus.": "Toutes les parties et tous les bonus.",
    "*\"I sign, I reload the page to see whether somebody answered, and my message is there twice. The "
                   "browser even asks me whether it should send the form again. Why should it?\"*": "*« Je signe, je recharge la page pour voir si quelqu'un a répondu, et mon message y est deux fois. Le navigateur me demande même s'il doit renvoyer le formulaire. Pourquoi le ferait-il ? »*",
    "`curl -i -d text=hello localhost:9000/sign` plays a browser that sends the form: look at the "
                   "status of the answer. The page that the visitor sees is the answer to a `POST`; what does the "
                   "browser send when this page is reloaded? The end of section @@ref:forms@@ tells it.": "`curl -i -d text=hello localhost:9000/sign` joue un navigateur qui envoie le formulaire : regardez le statut de la réponse. La page que voit le visiteur est la réponse à un `POST` ; qu'envoie le navigateur quand cette page est rechargée ? La fin de la section @@ref:forms@@ le dit.",
    "The program answers the `POST` with the page itself. A reload repeats the request that gave the "
                   "page, the `POST`. After the work the answer must be 303 with `Location: /`: the browser then "
                   "fetches the page with `GET`, and a reload repeats this `GET`.": "Le programme répond au `POST` par la page elle-même. Recharger répète la requête qui a donné la page, le `POST`. Une fois le travail fait, la réponse doit être 303 avec `Location: /` : le navigateur demande alors la page avec `GET`, et c'est ce `GET` que répète un rechargement.",
    "*\"Every night all the messages disappear. Nobody was there: the log only shows the robot of a "
                   "search engine, which reads the pages and follows the links, as robots do.\"*": "*« Chaque nuit, tous les messages disparaissent. Il n'y avait personne : le journal ne montre que le robot d'un moteur de recherche, qui lit les pages et suit les liens, comme font les robots. »*",
    "`curl -s localhost:9000/` after you have signed: how is a message deleted, with which method? "
                   "Section @@ref:methods@@: what may a robot, or a browser that fetches pages in advance, do without "
                   "asking anybody?": "`curl -s localhost:9000/` après avoir signé : comment un message est-il supprimé, avec quelle méthode ? Section @@ref:methods@@ : que peut faire un robot, ou un navigateur qui charge des pages à l'avance, sans rien demander à personne ?",
    "*delete* is a link, thus a `GET`, and a `GET` must change nothing. A robot follows every link. The "
                   "deletion needs a form with `method=\"post\"`, and `do_GET()` must not delete anything any more: "
                   "the old links are still in the lists of the robots.": "*delete* est un lien, donc un `GET`, et un `GET` ne doit rien changer. Un robot suit tous les liens. La suppression demande un formulaire avec `method=\"post\"`, et `do_GET()` ne doit plus rien supprimer : les anciens liens sont encore dans les listes des robots.",
    "*\"All was well until Zoë signed. Since then the end of the page is missing, and with each new "
                   "accent a bit more of it.\"*": "*« Tout allait bien jusqu'à ce que Zoë signe. Depuis, la fin de la page manque, et chaque nouvel accent en mange un peu plus. »*",
    "Sign with `héhé`, then compare what the server announces, `curl -i localhost:9000/`, with what "
                   "the page weighs: `curl -s localhost:9000/ | tail -3` shows where it stops. Section @@ref:body@@ "
                   "says in what `Content-Length` is counted.": "Signez avec `héhé`, puis comparez ce qu'annonce le serveur, `curl -i localhost:9000/`, avec ce que pèse la page : `curl -s localhost:9000/ | tail -3` montre où elle s'arrête. La section @@ref:body@@ dit en quoi se compte `Content-Length`.",
    "`len(text)` counts characters, `Content-Length` counts bytes, and `é` is two of them in UTF-8. "
                   "The client stops reading where it was told to. The length is the one of `text.encode()`.": "`len(text)` compte des caractères, `Content-Length` compte des octets, et `é` en fait deux en UTF-8. Le client arrête de lire là où on le lui a dit. La longueur est celle de `text.encode()`.",
    "*\"A search engine shows pages of ours that we removed a year ago. Its people say that our server "
                   "still has them. But when I click, I do read 'There is no old.html here'!\"*": "*« Un moteur de recherche montre des pages de chez nous que nous avons supprimées il y a un an. Ses équipes disent que notre serveur les a toujours. Pourtant, quand je clique, je lis bien 'There is no old.html here' ! »*",
    "Look at what a program sees: `curl -i localhost:9000/old.html`. Section @@ref:status@@ says what a "
                   "robot, a cache or a script reads of an answer.": "Regardez ce que voit un programme : `curl -i localhost:9000/old.html`. La section @@ref:status@@ dit ce qu'un robot, un cache ou un script lit d'une réponse.",
    "A file that does not exist is answered with the status 200 and a sentence. Only people read "
                   "sentences: the status must be 404.": "À un fichier qui n'existe pas, le programme répond par le statut 200 et une phrase. Seuls les humains lisent les phrases : le statut doit être 404.",
    "*\"The page comes, but without its colours. In my notes all the lines are glued together. And what "
                   "I download from there never opens with the right program.\"*": "*« La page arrive, mais sans ses couleurs. Dans mes notes, toutes les lignes sont collées. Et ce que je télécharge de là ne s'ouvre jamais avec le bon programme. »*",
    "`curl -I localhost:9000/NAME` for each of the four files, and compare the `Content-Type` with what "
                   "the file is. The console of Firefox (F12) says why the style sheet is refused. Section "
                   "@@ref:body@@.": "`curl -I localhost:9000/NOM` pour chacun des quatre fichiers, et comparez le `Content-Type` avec ce qu'est le fichier. La console de Firefox (F12) dit pourquoi la feuille de style est refusée. Section @@ref:body@@.",
    "Every file is sent as `text/html`. The browser believes this header, not the name: a style sheet "
                   "of this type is ignored, and a text is read as HTML, where the ends of lines mean nothing. The "
                   "table `TYPES` is there, and must be used.": "Chaque fichier est envoyé en `text/html`. Le navigateur croit cet en-tête, pas le nom : une feuille de style de ce type est ignorée, et un texte est lu comme du HTML, où les fins de ligne ne veulent rien dire. La table `TYPES` est là, et doit être utilisée.",
    "*\"Our link checker asks for each file with HEAD, over one connection. The first answer is right, "
                   "from the second one on it says that the server speaks nonsense. With one connection per file it "
                   "works.\"*": "*« Notre vérificateur de liens demande chaque fichier avec HEAD, sur une seule connexion. La première réponse est bonne ; à partir de la deuxième, il dit que le serveur raconte n'importe quoi. Avec une connexion par fichier, tout marche. »*",
    "Send a `HEAD` by hand and look at **everything** that comes: `printf 'HEAD /notes.txt HTTP/1.1"
                   "\\r\\nHost: dev\\r\\nConnection: close\\r\\n\\r\\n' | nc localhost 9000`. What does section "
                   "@@ref:body@@ say of the answers to a `HEAD`?": "Envoyez un `HEAD` à la main et regardez **tout** ce qui arrive : `printf 'HEAD /notes.txt HTTP/1.1\\r\\nHost: dev\\r\\nConnection: close\\r\\n\\r\\n' | nc localhost 9000`. Que dit la section @@ref:body@@ des réponses à un `HEAD` ?",
    "The answer to `HEAD` carries the body of the file. The client does not read one, since there must "
                   "be none, and takes these bytes for the beginning of the next answer. `do_HEAD()` must send the "
                   "status and the headers only.": "La réponse à `HEAD` porte le corps du fichier. Le client n'en lit pas, puisqu'il ne doit pas y en avoir, et prend ces octets pour le début de la réponse suivante. `do_HEAD()` ne doit envoyer que le statut et les en-têtes.",
    "*\"They have moved the service to another address. They say that every client follows, and with "
                   "`curl -L` it is true. Our program is refused since that day.\"*": "*« Ils ont déménagé le service à une autre adresse. Ils disent que tous les clients suivent, et avec `curl -L` c'est vrai. Notre programme est refusé depuis ce jour-là. »*",
    "`curl -v -L --json '{\"text\": \"hello\"}'` and the address: look at the status of the first "
                   "answer and at the method of the second request. Then `nc -l -p 9000`, or the message of the "
                   "program, shows what ours sends. The end of section @@ref:status@@ says when the method may "
                   "change.": "`curl -v -L --json '{\"text\": \"hello\"}'` et l'adresse : regardez le statut de la première réponse et la méthode de la seconde requête. Puis `nc -l -p 9000`, ou le message du programme, montre ce qu'envoie le nôtre. La fin de la section @@ref:status@@ dit quand la méthode peut changer.",
    "After any redirection the program goes on with a `GET` without a body. This is right for 301, 302 "
                   "and 303. After 307 and 308 the same request must be sent again: same method, same body.": "Après une redirection, quelle qu'elle soit, le programme continue avec un `GET` sans corps. C'est juste pour 301, 302 et 303. Après 307 et 308, la même requête doit être renvoyée : même méthode, même corps.",
    "*\"The message arrives. But the answer that I read has little black diamonds in place of the "
                   "accents. The people of the service say that it is right on their side.\"*": "*« Le message arrive. Mais la réponse que je lis a de petits losanges noirs à la place des accents. Les gens du service disent que tout est bon de leur côté. »*",
    "`curl -i -L --json '{\"text\": \"hello\"}'` and the address: what does the header `Content-Type` "
                   "of the answer say? Section @@ref:body@@: the same letter is not the same bytes everywhere.": "`curl -i -L --json '{\"text\": \"hello\"}'` et l'adresse : que dit l'en-tête `Content-Type` de la réponse ? Section @@ref:body@@ : une même lettre ne donne pas les mêmes octets partout.",
    "The program reads the answer as UTF-8 whatever the server says; this one says "
                   "`charset=iso-8859-1`. `reply.headers.get_content_charset(\"utf-8\")` gives the charset that was "
                   "announced, and UTF-8 when there is none.": "Le programme lit la réponse en UTF-8 quoi que dise le serveur ; celui-ci dit `charset=iso-8859-1`. `reply.headers.get_content_charset(\"utf-8\")` donne le charset annoncé, et UTF-8 quand il n'y en a pas.",
    "*\"Yesterday their server was broken for three hours. Our script calls this program and stops at "
                   "the first error: it never stopped, and three hours of messages are lost.\"*": "*« Hier, leur serveur a été en panne pendant trois heures. Notre script appelle ce programme et s'arrête à la première erreur : il ne s'est jamais arrêté, et trois heures de messages sont perdues. »*",
    "Send a message to `/hooks/broken` of the same server, which always fails, then `echo $?`. The top "
                   "of the file says what must happen. Who looks at the status of the answer?": "Envoyez un message à `/hooks/broken` du même serveur, qui échoue toujours, puis `echo $?`. Le haut du fichier dit ce qui doit se passer. Qui regarde le statut de la réponse ?",
    "The program prints the body and ends with 0, whatever the status. For Python an answer 500 is an "
                   "answer like any other: `http.client` raises nothing. The program must look at `reply.status`.": "Le programme affiche le corps et se termine par 0, quel que soit le statut. Pour Python, une réponse 500 est une réponse comme une autre : `http.client` ne lève rien. C'est au programme de regarder `reply.status`.",
    "\nIn the program, remove the lines marked `-` and add those marked `+`:\n": """
Dans le programme, supprimez les lignes marquées `-` et ajoutez celles marquées `+` :
""",
    "HTTP by hand: this session": "HTTP à la main : cette séance",
    """
**The machines** are on one network, `{network}`.

| machine | address | role |
|---|---|---|
| `dev` | {dev} | you work here, in `{directory}`; Firefox is installed |
| `site` | {site} | given, no terminal: the four sites below, and difficult clients for your servers |

| site | content |
|---|---|
| `http://www.{domain}` | the pages of part 1 |
| `http://api.{domain}` | a collection, `/{name}` (part 2) |
| `http://depot.{domain}` | another collection `/{name}`, to try `sync.sh` |
| `http://news.{domain}` | a report, a list, orders, messages (parts 4, 6 and 7) |

**In `{directory}` on `dev`**:

| file | content |
|---|---|
| `raw/` | the requests that you write by hand (part 1), and an example |
| `sync.sh`, `members.py`, `gate.py`, `fresh.sh`, `cached.py` | the programs to complete (parts 2 to 4) |
| `cors.py`, `harvest.py`, `order.py` | the same for the parts 5 and 6 |
| `repair/` | three programs that somebody else wrote, with one fault each (part 7) |
| `ws.py`, `ranges.py`, `events.py`, `speak.py` | the bonuses |
| `web.py` | the small server under your programs; do not change it, the evaluation uses its own copy |
| `wanted.json`, `page.html`, `samples/`, `pages/` | files to try your programs with |
| `given/` | the programs as they were at the start, in case you need one again |

Each program says at its top what it must do, and the evaluation follows this text to the letter. The body stops with
`NotImplementedError`, or with an error message, where your work begins. You may change everything in it, add functions,
use any module of Python; keep the name of the file and its arguments. `nano`, `vim`, `tmux`, `curl` and `jq` are
installed.

**Your servers.** With `web.py` you write one function: it receives a request and returns an `Answer`, a status, headers
and a body. **What you return is what is sent**: only `Date` and `Content-Length` are added. Read the top of `web.py`
first. Errors appear in the terminal of the program.

**How to try one.** Start it in a terminal of `dev`, on any free port, for example `./members.py 9000`, and open a
second terminal: `curl -i localhost:9000/login`, or `firefox-esr http://localhost:9000/login &`. Then ask `site` for
its difficult clients:

```
try-server members 9000
```

It tells what each client sends and receives, and **does not say whether it is right**: compare with the text at the top
of the program. The kinds are `members`, `gate`, `cached`, `cors`, `ws`, `ranges`, `events`, `speak`, `guestbook` and
`files`.

**What the evaluation does.** It copies your files to a machine that you do not see, and runs them there against
clients and servers of its own: a cache, a browser that follows the rules of CORS, a server that is busy or loses its
answers. It looks at what goes over the network, what the programs print and their exit status, never at how they are
written. They run under an account without rights, on other ports, with a time limit. It takes about ten seconds.

The parts are independent: do them in any order; a part done gives all its points.
""": """
**Les machines** sont sur un seul réseau, `{network}`.

| machine | adresse | rôle |
|---|---|---|
| `dev` | {dev} | vous travaillez ici, dans `{directory}` ; Firefox est installé |
| `site` | {site} | donnée, sans terminal : les quatre sites ci-dessous, et des clients difficiles pour vos serveurs |

| site | contenu |
|---|---|
| `http://www.{domain}` | les pages de la partie 1 |
| `http://api.{domain}` | une collection, `/{name}` (partie 2) |
| `http://depot.{domain}` | une autre collection `/{name}`, pour essayer `sync.sh` |
| `http://news.{domain}` | un rapport, une liste, des commandes, des messages (parties 4, 6 et 7) |

**Dans `{directory}` sur `dev`** :

| fichier | contenu |
|---|---|
| `raw/` | les requêtes que vous écrivez à la main (partie 1), et un exemple |
| `sync.sh`, `members.py`, `gate.py`, `fresh.sh`, `cached.py` | les programmes à compléter (parties 2 à 4) |
| `cors.py`, `harvest.py`, `order.py` | de même pour les parties 5 et 6 |
| `repair/` | trois programmes écrits par quelqu'un d'autre, avec un défaut chacun (partie 7) |
| `ws.py`, `ranges.py`, `events.py`, `speak.py` | les bonus |
| `web.py` | le petit serveur sous vos programmes ; ne le modifiez pas, l'évaluation utilise sa propre copie |
| `wanted.json`, `page.html`, `samples/`, `pages/` | des fichiers pour essayer vos programmes |
| `given/` | les programmes tels qu'ils étaient au départ, si vous en avez de nouveau besoin |

Chaque programme dit en tête de fichier ce qu'il doit faire, et l'évaluation suit ce texte à la lettre. Le corps
s'arrête sur `NotImplementedError`, ou sur un message d'erreur, là où commence votre travail. Vous pouvez tout y
changer, ajouter des fonctions, utiliser n'importe quel module de Python ; gardez le nom du fichier et ses arguments.
`nano`, `vim`, `tmux`, `curl` et `jq` sont installés.

**Vos serveurs.** Avec `web.py`, vous écrivez une seule fonction : elle reçoit une requête et renvoie une `Answer`, un
statut, des en-têtes et un corps. **Ce que vous renvoyez est ce qui est envoyé** : seuls `Date` et `Content-Length` sont
ajoutés. Lisez d'abord le haut de `web.py`. Les erreurs apparaissent dans le terminal du programme.

**Comment en essayer un.** Lancez-le dans un terminal de `dev`, sur un port libre quelconque, par exemple
`./members.py 9000`, et ouvrez un second terminal : `curl -i localhost:9000/login`, ou
`firefox-esr http://localhost:9000/login &`. Demandez ensuite à `site` ses clients difficiles :

```
try-server members 9000
```

La commande raconte ce que chaque client envoie et reçoit, et **ne dit pas si c'est juste** : comparez avec le texte en
haut du programme. Les sortes sont `members`, `gate`, `cached`, `cors`, `ws`, `ranges`, `events`, `speak`, `guestbook`
et `files`.

**Ce que fait l'évaluation.** Elle copie vos fichiers sur une machine que vous ne voyez pas, et les y lance face à des
clients et à des serveurs à elle : un cache, un navigateur qui suit les règles de CORS, un serveur débordé ou qui perd
ses réponses. Elle regarde ce qui passe sur le réseau, ce que les programmes affichent et leur code de retour, jamais la
façon dont ils sont écrits. Ils tournent sous un compte sans droits, sur d'autres ports, avec un temps limité. Elle dure
environ dix secondes.

Les parties sont indépendantes : faites-les dans l'ordre que vous voulez ; une partie terminée donne tous ses points.
""",
    """
**For the instructor.** `final` applies every part and every bonus (115 + 18); `solve_part1` to `solve_part7` and the
four `solve_bonus_…` states apply one part each. Every question ends with its solution.

The files run on the hidden machine `judge` ({judge}). `sre cat --tests` on an archive shows the JSON document of facts
that the tool printed there: each answer with its headers, what each program printed and returned, and its last error
messages. The API of part 2 is read on `site`, with the list of the requests that changed something. The names, codes,
accounts, passwords, the cookie, the allowed origins, the delays and the three faults are drawn for each project: the
files of a neighbour do not fit.

The faults of part 7 here: `guestbook.py` *{guestbook}*, `files.py` *{files}*, `notify.py` *{notify}*.
""": """
**Pour l'enseignant.** `final` applique toutes les parties et tous les bonus (115 + 18) ; `solve_part1` à `solve_part7`
et les quatre états `solve_bonus_…` appliquent une seule partie chacun. Chaque question se termine par sa solution.

Les fichiers tournent sur la machine cachée `judge` ({judge}). `sre cat --tests` sur une archive montre le document JSON
de faits que l'outil y a affiché : chaque réponse avec ses en-têtes, ce que chaque programme a affiché et renvoyé, et
ses derniers messages d'erreur. L'API de la partie 2 est lue sur `site`, avec la liste des requêtes qui ont changé
quelque chose. Les noms, les codes, les comptes, les mots de passe, le cookie, les origines autorisées, les délais et
les trois défauts sont tirés au sort pour chaque projet : les fichiers d'un voisin ne conviennent pas.

Les défauts de la partie 7, ici : `guestbook.py` *{guestbook}*, `files.py` *{files}*, `notify.py` *{notify}*.
""",
    "Part 1 — A request by hand": "Partie 1 — Une requête à la main",
    "Three requests, byte by byte": "Trois requêtes, octet par octet",
    """
Sections @@ref:message@@, @@ref:forms@@, @@ref:body@@ and @@ref:connection@@. Look at `raw/example.http` with `cat -A`,
then send it: `nc {www} 80 < raw/example.http`.

Write three files in `raw/`. Each one holds exactly what a browser would send to `{www}`, and you send it with `nc` in
the same way.

**`raw/page.http`**: the page `{page_path}`, with these two fields **in the address**. The connection closes after the
answer.

| field | value |
|---|---|
{page_fields}

**`raw/form.http`**: a form sent with `POST` to `{form_path}`, with these two fields **in the body**. The connection
closes after the answer.

| field | value |
|---|---|
{form_fields}

**`raw/two.http`**: two requests on **one** connection, first only the headers of `{head}`, then the page `{get}`. The
connection closes after the second answer, not before.

`{www}` tells what it understood, or what it could not read. The evaluation reads your files as a strict server does,
byte by byte.
""": """
Sections @@ref:message@@, @@ref:forms@@, @@ref:body@@ et @@ref:connection@@. Regardez `raw/example.http` avec `cat -A`,
puis envoyez-le : `nc {www} 80 < raw/example.http`.

Écrivez trois fichiers dans `raw/`. Chacun contient exactement ce qu'un navigateur enverrait à `{www}`, et vous
l'envoyez avec `nc` de la même façon.

**`raw/page.http`** : la page `{page_path}`, avec ces deux champs **dans l'adresse**. La connexion se ferme après la
réponse.

| champ | valeur |
|---|---|
{page_fields}

**`raw/form.http`** : un formulaire envoyé avec `POST` à `{form_path}`, avec ces deux champs **dans le corps**. La
connexion se ferme après la réponse.

| champ | valeur |
|---|---|
{form_fields}

**`raw/two.http`** : deux requêtes sur **une seule** connexion, d'abord les en-têtes seuls de `{head}`, puis la page
`{get}`. La connexion se ferme après la seconde réponse, pas avant.

`{www}` dit ce qu'il a compris, ou ce qu'il n'a pas pu lire. L'évaluation lit vos fichiers comme le fait un serveur
strict, octet par octet.
""",
    """
**Hint 1.** Section @@ref:message@@ shows the shape of a request and how to write the ends of lines, section
@@ref:forms@@ how the fields are written, section @@ref:body@@ how a body is counted, section @@ref:methods@@ the method
that asks for the headers alone.
""": """
**Indice 1.** La section @@ref:message@@ montre la forme d'une requête et la façon d'écrire les fins de ligne, la
section @@ref:forms@@ comment s'écrivent les champs, la section @@ref:body@@ comment se compte un corps, la section
@@ref:methods@@ la méthode qui demande les en-têtes seuls.
""",
    """
**Hint 2.**

- Encode each value **alone**, then put `=` and `&` between them: encoded together, these two signs would disappear.
- The end of the headers is an empty line. A `GET` ends with it: the file ends with two CR LF.
- `Content-Length` counts the body once it is encoded. It is ASCII then: as many bytes as characters.
  `printf %s 'BODY' | wc -c` counts, `echo` would add one.
- The type of the body is compulsory: without it the server does not know that this is a form.
- `sed 's/$/\\r/'` also adds a CR to the last line: write the head and the body of the form separately, for example with
  two `printf` between braces, `{ printf ... ; printf ... ; } > raw/form.http`.
- In `raw/two.http` only the second request asks to close. If `nc` does not end, nobody asked for it.
""": """
**Indice 2.**

- Encodez chaque valeur **séparément**, puis mettez les `=` et les `&` entre elles : encodés avec le reste, ces deux
  signes disparaîtraient.
- La fin des en-têtes est une ligne vide. Un `GET` se termine par elle : le fichier finit par deux CR LF.
- `Content-Length` compte le corps une fois encodé. C'est alors de l'ASCII : autant d'octets que de caractères.
  `printf %s 'CORPS' | wc -c` compte, `echo` en ajouterait un.
- Le type du corps est obligatoire : sans lui, le serveur ne sait pas que c'est un formulaire.
- `sed 's/$/\\r/'` ajoute aussi un CR à la dernière ligne : écrivez séparément la tête et le corps du formulaire, par
  exemple avec deux `printf` entre accolades, `{ printf ... ; printf ... ; } > raw/form.http`.
- Dans `raw/two.http`, seule la seconde requête demande de fermer. Si `nc` ne se termine pas, personne ne l'a demandé.
""",
    """
**Hint 3.** The lines of the three files. Each one ends with CR LF, but for the body of the form; the `HEAD` and each
`GET` have an empty line after their headers, also at the end of the file.
""": """
**Indice 3.** Les lignes des trois fichiers. Chacune se termine par CR LF, sauf le corps du formulaire ; le `HEAD` et
chaque `GET` ont une ligne vide après leurs en-têtes, y compris à la fin du fichier.
""",
    """
**Solution.** The three files, written by a shell:
""": """
**Solution.** Les trois fichiers, écrits par un shell :
""",
    """
Any other headers are accepted, `%20` as well as `+` for a space, and an end of line after the body. An `&`, a `+` or an
accent that is not encoded changes the value or makes the request unreadable.
""": """
Tout autre en-tête est accepté, `%20` aussi bien que `+` pour un espace, et une fin de ligne après le corps. Un `&`, un
`+` ou un accent qui n'est pas encodé change la valeur ou rend la requête illisible.
""",
    "A trail to follow": "Une piste à suivre",
    """
Section @@ref:status@@. Start at `http://{www}{start}`. Every answer refuses, or sends you elsewhere, and says why and
what to do next: in its **status** and in its **headers**. Follow the trail with `curl -i` or `curl -v`, **without
`-L`**, one request at a time. The first word is in a header of the answer that says that something was created; the
second one is at the end.
""": """
Section @@ref:status@@. Partez de `http://{www}{start}`. Chaque réponse refuse, ou vous envoie ailleurs, et dit pourquoi
et quoi faire ensuite : dans son **statut** et dans ses **en-têtes**. Suivez la piste avec `curl -i` ou `curl -v`,
**sans `-L`**, une requête à la fois. Le premier mot est dans un en-tête de la réponse qui dit que quelque chose a été
créé ; le second est au bout de la piste.
""",
    """
**Hint 1.** The table of section @@ref:status@@ has a line for each status that you meet, with the header that goes with
it. Section @@ref:api@@ has the options of `curl`.
""": """
**Indice 1.** Le tableau de la section @@ref:status@@ a une ligne pour chaque statut que vous rencontrez, avec l'en-tête
qui l'accompagne. La section @@ref:api@@ donne les options de `curl`.
""",
    """
**Hint 2.**

- 302: ask for the address in `Location`; it is relative to the same site.
- 405: `Allow` names the method that works.
- 415: the server does not read this kind of body; `Accept` names the kind it reads. An empty object will do.
- 201: the new object is at the address in `Location`. Read the other headers of this answer too.
- 406: `curl` accepts everything by default, `*/*`; this server wants to hear the exact type, in the header `Accept` of
  your request.
""": """
**Indice 2.**

- 302 : demandez l'adresse qui est dans `Location` ; elle est relative au même site.
- 405 : `Allow` nomme la méthode qui convient.
- 415 : le serveur ne lit pas ce genre de corps ; `Accept` nomme celui qu'il lit. Un objet vide suffit.
- 201 : le nouvel objet est à l'adresse donnée par `Location`. Lisez aussi les autres en-têtes de cette réponse.
- 406 : `curl` accepte tout par défaut, `*/*` ; ce serveur veut entendre le type exact, dans l'en-tête `Accept` de votre
  requête.
""",
    """
**Hint 3.** The requests, one after the other:
""": """
**Indice 3.** Les requêtes, l'une après l'autre :
""",
    """
**Solution.** 302, 405, 201, 406, 200:
""": """
**Solution.** Dans l'ordre, 302, 405, 201, 406 et 200 :
""",
    """
The first word, `{word1}`, is in the header `{header}` of the 201; the second one, `{word2}`, in the body of the last
answer.
""": """
Le premier mot, `{word1}`, est dans l'en-tête `{header}` du 201 ; le second, `{word2}`, dans le corps de la dernière
réponse.
""",
    """
**The words.**

- the word in the header: @@{word1:[A-Za-z-]*}@@
- the word at the end of the trail: @@{word2:[A-Za-z-]*}@@
""": """
**Les mots.**

- le mot de l'en-tête : @@{word1:[A-Za-z-]*}@@
- le mot au bout de la piste : @@{word2:[A-Za-z-]*}@@
""",
    """
**Hint 1.** The first word is the value of a header whose name begins with `X-`, in the answer 201; the second one comes
after the semicolon, in the body of the only answer 200.
""": """
**Indice 1.** Le premier mot est la valeur d'un en-tête dont le nom commence par `X-`, dans la réponse 201 ; le second
vient après le point-virgule, dans le corps de la seule réponse 200.
""",
    "page.http: a request that a strict server reads, with the two fields in the address": "page.http : une requête qu'un serveur strict sait lire, avec les deux champs dans l'adresse",
    "form.http: the two fields in the body, its type, its length in bytes": "form.http : les deux champs dans le corps, son type, sa longueur en octets",
    "two.http: HEAD, then GET, on one connection that closes after the second one": "two.http : HEAD, puis GET, sur une seule connexion qui se ferme après le second",
    "the word of the header that comes with the 201": "le mot de l'en-tête qui accompagne le 201",
    "the word at the end of the trail": "le mot au bout de la piste",
    "Part 2 — An API from the shell": "Partie 2 — Une API depuis le shell",
    "Four changes by hand": "Quatre changements à la main",
    """
Sections @@ref:api@@ and @@ref:methods@@. `{url}` is a collection. Look at it first: the whole list, one object, only
those of one place (`?place=...`); `http://api.{domain}/` names the fields and their types.

With `curl`, make these four changes, and nothing else. **Create** one {one}, and **replace** `{put_code}`, whole:

| field | the new {one} | the new content of `{put_code}` |
|---|---|---|
{fields}

Then:

- in `{patch_code}`, change two things and leave the rest as it is: `state` becomes `broken`, and `place` is **removed**
  (not empty, not `null`: gone);
- delete `{delete}`.

What the API does not accept, it refuses, and says why. If something went wrong, `curl -X POST
http://api.{domain}/reset` puts everything back as it was at the beginning. The evaluation reads what the collection
holds, and which requests did it.
""": """
Sections @@ref:api@@ et @@ref:methods@@. `{url}` est une collection. Regardez-la d'abord : la liste entière, un objet,
seulement ceux d'un lieu (`?place=...`) ; `http://api.{domain}/` donne les champs et leurs types.

Avec `curl`, faites ces quatre changements, et rien d'autre. **Créez** un objet (*{one}*), et **remplacez**
`{put_code}`, en entier :

| champ | le nouvel objet (*{one}*) | le nouveau contenu de `{put_code}` |
|---|---|---|
{fields}

Puis :

- dans `{patch_code}`, changez deux choses et laissez le reste tel quel : `state` devient `broken`, et `place` est
  **supprimé** (ni vide, ni `null` : disparu) ;
- supprimez `{delete}`.

Ce que l'API n'accepte pas, elle le refuse, et dit pourquoi. Si quelque chose s'est mal passé, `curl -X POST
http://api.{domain}/reset` remet tout comme au début. L'évaluation lit ce que contient la collection, et quelles
requêtes l'ont fait.
""",
    """
**Hint 1.** The first table of section @@ref:api@@ says which method goes to the collection and which one to an object;
the second one has the options of `curl`.
""": """
**Indice 1.** Le premier tableau de la section @@ref:api@@ dit quelle méthode s'adresse à la collection et laquelle à un
objet ; le second donne les options de `curl`.
""",
    """
**Hint 2.**

- `--json` sends a `POST`; with `-X` it sends the same body with another method.
- The numbers of JSON have no quotes: `"4"` is refused where a number is wanted.
- A `PUT` with only the fields that change would lose the others. For the third change this is not what you want.
- `PATCH` with `--json` is refused: 415, and the header `Accept` of the answer names the type it reads. With `-H` you
  choose the `Content-Type`, with `-d` you give the body.
- In this type of body, `null` means "remove this field".
- Two `POST` create two objects: look at the list before you try again.
""": """
**Indice 2.**

- `--json` envoie un `POST` ; avec `-X`, il envoie le même corps avec une autre méthode.
- Les nombres de JSON n'ont pas de guillemets : `"4"` est refusé là où un nombre est demandé.
- Un `PUT` avec les seuls champs qui changent perdrait les autres. Pour le troisième changement, ce n'est pas ce que
  vous voulez.
- `PATCH` avec `--json` est refusé : 415, et l'en-tête `Accept` de la réponse nomme le type que lit le serveur. Avec
  `-H` vous choisissez le `Content-Type`, avec `-d` vous donnez le corps.
- Dans ce type de corps, `null` veut dire « supprime ce champ ».
- Deux `POST` créent deux objets : regardez la liste avant de recommencer.
""",
    """
**Hint 3.** The four requests:
""": """
**Indice 3.** Les quatre requêtes :
""",
    """
**Solution.** The four requests, then a look at the result:
""": """
**Solution.** Les quatre requêtes, puis un regard sur le résultat :
""",
    """
The state `solve_part2` starts again from the beginning before it makes them.
""": """
L'état `solve_part2` repart du début avant de les faire.
""",
    "sync.sh: a server that follows a file": "sync.sh : un serveur qui suit un fichier",
    """
Section @@ref:api@@. Write `sync.sh` with `curl` and `jq`: after it, the collection holds exactly the objects of the
file. Read the top of the script, then try it on `depot`:

| command | what must happen |
|---|---|
| `./sync.sh wanted.json {url}` | the collection is like the file; `echo $?` shows 0 |
| the same again | nothing to do: not one `PUT`, `POST` or `DELETE` |
| `./sync.sh wanted.json http://depot.{domain}/nothing` | a message, a status other than 0 |

`curl -X POST http://depot.{domain}/reset` puts the collection back. The evaluation uses another file and another
server: names with quotes, spaces and accents, a server whose list cannot be read (then nothing may be written or
deleted), one that refuses the changes.
""": """
Section @@ref:api@@. Écrivez `sync.sh` avec `curl` et `jq` : après lui, la collection contient exactement les objets du
fichier. Lisez le haut du script, puis essayez-le sur `depot` :

| commande | ce qui doit se passer |
|---|---|
| `./sync.sh wanted.json {url}` | la collection est comme le fichier ; `echo $?` affiche 0 |
| la même encore | rien à faire : pas un seul `PUT`, `POST` ou `DELETE` |
| `./sync.sh wanted.json http://depot.{domain}/nothing` | un message, un code de retour autre que 0 |

`curl -X POST http://depot.{domain}/reset` remet la collection en place. L'évaluation utilise un autre fichier et un
autre serveur : des noms avec des guillemets, des espaces et des accents, un serveur dont la liste ne peut pas être lue
(rien ne doit alors être écrit ni supprimé), un autre qui refuse les changements.
""",
    """
**Hint 1.** Section @@ref:api@@: the examples of `jq`, the remark on `curl -f`, and the first line of a script that
notices errors.
""": """
**Indice 1.** Section @@ref:api@@ : les exemples de `jq`, la remarque sur `curl -f`, et la première ligne d'un script
qui remarque les erreurs.
""",
    """
**Hint 2.**

- `PUT` on `URL/CODE` creates the object when it does not exist: creating and replacing are the same request.
- Turn each list into an object, one key per code, its value being the other fields: then the comparison is
  `$wanted[$code] == $there[$code]`.
- `keys[]` prints the codes one per line; with `jq -r` a `for` loop of the shell can read them.
- Leave out the codes for which both sides are equal: the second run then writes nothing.
- Send what `jq` prints straight to `curl`, with `--json @-`: no quote and no accent can break it.
- Without `-f`, a list that cannot be read looks like an empty one, and your script would write everything again.
  Without `pipefail`, the failure of `curl` before a `|` is not seen.
- To see the requests: `bash -x sync.sh ...`.
""": """
**Indice 2.**

- `PUT` sur `URL/CODE` crée l'objet quand il n'existe pas : créer et remplacer sont la même requête.
- Transformez chaque liste en un objet, une clé par code, sa valeur étant les autres champs : la comparaison est alors
  `$wanted[$code] == $there[$code]`.
- `keys[]` affiche les codes un par ligne ; avec `jq -r`, une boucle `for` du shell sait les lire.
- Laissez de côté les codes pour lesquels les deux côtés sont égaux : la seconde exécution n'écrit alors rien.
- Envoyez directement à `curl` ce qu'affiche `jq`, avec `--json @-` : aucun guillemet, aucun accent ne peut le casser.
- Sans `-f`, une liste illisible ressemble à une liste vide, et votre script réécrirait tout. Sans `pipefail`, l'échec
  de `curl` avant un `|` ne se voit pas.
- Pour voir les requêtes : `bash -x sync.sh ...`.
""",
    """
**Hint 3.** What comes after `url=$2`:
""": """
**Indice 3.** Ce qui vient après `url=$2` :
""",
    """
**Solution.** What comes after `url=$2`:
""": """
**Solution.** Ce qui vient après `url=$2` :
""",
    """
A `POST` cannot be used here: the server would choose the codes.
""": """
Un `POST` ne convient pas ici : c'est le serveur qui choisirait les codes.
""",
    "the new object is there, once, created by a POST": "le nouvel objet est là, une seule fois, créé par un POST",
    "the object replaced has the new fields and no other": "l'objet remplacé a les nouveaux champs et aucun autre",
    "two fields changed by a PATCH, the others as they were": "deux champs changés par un PATCH, les autres tels quels",
    "the object to delete is gone": "l'objet à supprimer a disparu",
    "nothing else has changed": "rien d'autre n'a changé",
    "sync.sh: what is missing on the server is created": "sync.sh : ce qui manque sur le serveur est créé",
    "sync.sh: what differs is replaced, what is the same is left alone": "sync.sh : ce qui diffère est remplacé, ce qui est identique n'est pas touché",
    "sync.sh: what is not in the file is deleted, nothing else": "sync.sh : ce qui n'est pas dans le fichier est supprimé, rien d'autre",
    "sync.sh: a second run writes nothing, and ends with 0": "sync.sh : une seconde exécution n'écrit rien, et se termine par 0",
    "sync.sh: a server that fails is noticed; nothing is written without its list": "sync.sh : un serveur qui échoue est remarqué ; rien n'est écrit sans sa liste",
    "Part 3 — Who is asking?": "Partie 3 — Qui demande ?",
    "members.py: a session": "members.py : une session",
    """
Section @@ref:cookies@@. `members.py PORT` is a site where members sign in. The pages are given; the session is yours.
Read the top of the file, then write `sign_in()`, `member()` and `sign_out()`.

Try it in Firefox with `{login}` and the password `{password}` (the tab *Storage* of the tools, F12, shows the
cookie), and with `curl`:

```
curl -i -c jar -d login={login} -d password={password} localhost:9000/login
curl -i -b jar localhost:9000/me
```

Then **keep a copy of the cookie**, sign out in the browser, and use the copy: `curl -i -b jar localhost:9000/me` must
send you to `/login`. `try-server members 9000` plays all this.
""": """
Section @@ref:cookies@@. `members.py PORT` est un site où des membres se connectent. Les pages sont données ; la session
est à vous. Lisez le haut du fichier, puis écrivez `sign_in()`, `member()` et `sign_out()`.

Essayez-le dans Firefox avec `{login}` et le mot de passe `{password}` (l'onglet *Storage* des outils, F12, montre le
cookie), et avec `curl` :

```
curl -i -c jar -d login={login} -d password={password} localhost:9000/login
curl -i -b jar localhost:9000/me
```

Ensuite, **gardez une copie du cookie**, déconnectez-vous dans le navigateur, et utilisez la copie :
`curl -i -b jar localhost:9000/me` doit vous renvoyer vers `/login`. `try-server members 9000` joue tout cela.
""",
    """
**Hint 1.** Section @@ref:cookies@@: the table of the attributes, one for each wish at the top of the file, and the
paragraph *A session*.
""": """
**Indice 1.** Section @@ref:cookies@@ : le tableau des attributs, un pour chaque souhait exprimé en haut du fichier, et
le paragraphe *Une session*.
""",
    """
**Hint 2.**

- `sessions` is what the server remembers. Signing in adds a line to it, signing out removes **one**.
- The value of the cookie: `secrets.token_urlsafe(32)`, new at each sign-in, also for the same member.
- An unknown login must not make the program fail: `MEMBERS[login]` raises a `KeyError`.
- Do not write `Secure`: this server speaks HTTP, and the browser would throw the cookie away.
- Without `Path=/`, all seems right as long as every page is at the root; do not rely on it.
- To make a browser forget a cookie: the same name, the same path, `Max-Age=0`. This alone does not close the session.
""": """
**Indice 2.**

- `sessions` est ce que le serveur retient. Se connecter y ajoute une ligne, se déconnecter en supprime **une**.
- La valeur du cookie : `secrets.token_urlsafe(32)`, nouvelle à chaque connexion d'un membre, même si c'est le même.
- Un login inconnu ne doit pas faire échouer le programme : `MEMBERS[login]` lève une `KeyError`.
- N'écrivez pas `Secure` : ce serveur parle HTTP, et le navigateur jetterait le cookie.
- Sans `Path=/`, tout semble bon tant que chaque page est à la racine ; ne comptez pas là-dessus.
- Pour faire oublier un cookie à un navigateur : le même nom, le même chemin, `Max-Age=0`. Cela seul ne ferme pas la
  session.
""",
    """
**Hint 3.** The functions of `members.py`:
""": """
**Indice 3.** Les fonctions de `members.py` :
""",
    """
**Solution.** The functions of `members.py`:
""": """
**Solution.** Les fonctions de `members.py` :
""",
    """
`SameSite=Strict` is accepted as well. A signed cookie without anything on the server cannot be closed: a copy would
still work after the sign-out.
""": """
`SameSite=Strict` est accepté aussi. Un cookie signé, sans rien sur le serveur, ne peut pas être fermé : une copie
marcherait encore après la déconnexion.
""",
    "gate.py: a password, then a token": "gate.py : un mot de passe, puis un jeton",
    """
Section @@ref:auth@@. `gate.py` is an API for programs. Read the top of the file, then write `person()`, `holder()` and
`answer()`. The three accounts are in `PASSWORDS`; `{administrator}` is the administrator.

| command | what must happen |
|---|---|
| `curl -i -u {login}:{password} localhost:9000/report` | 200 and the report |
| `curl -i -u '{colon}:{colon_password}' localhost:9000/report` | the same: this password holds a colon |
| `curl -i -u {login}:wrong localhost:9000/report` | 401 and `WWW-Authenticate: Basic realm="{realm}"` |
| `curl -sS -u {login}:{password} -X POST localhost:9000/token` | a JSON object with a new token |
| `curl -i -H 'Authorization: Bearer THE_TOKEN' localhost:9000/items` | 200 and the list |
| the same with `-X DELETE` | 403: `{login}` is not the administrator |

Start it with a short life, `./gate.py 9000 5`, to see a token die. `try-server gate 9000` waits for it, with
`./gate.py 9000 2`.
""": """
Section @@ref:auth@@. `gate.py` est une API pour des programmes. Lisez le haut du fichier, puis écrivez `person()`,
`holder()` et `answer()`. Les trois comptes sont dans `PASSWORDS` ; l'administrateur est `{administrator}`.

| commande | ce qui doit se passer |
|---|---|
| `curl -i -u {login}:{password} localhost:9000/report` | 200 et le rapport |
| `curl -i -u '{colon}:{colon_password}' localhost:9000/report` | de même : ce mot de passe contient un deux-points |
| `curl -i -u {login}:wrong localhost:9000/report` | 401 et `WWW-Authenticate: Basic realm="{realm}"` |
| `curl -sS -u {login}:{password} -X POST localhost:9000/token` | un objet JSON avec un nouveau jeton |
| `curl -i -H 'Authorization: Bearer LE_JETON' localhost:9000/items` | 200 et la liste |
| la même avec `-X DELETE` | 403 : `{login}` n'est pas l'administrateur |

Lancez-le avec une durée de vie courte, `./gate.py 9000 5`, pour voir mourir un jeton. `try-server gate 9000` attend sa
fin, avec `./gate.py 9000 2`.
""",
    """
**Hint 1.** Section @@ref:auth@@: the two shapes of the header, the remark on the first colon, and the difference
between 401 and 403.
""": """
**Indice 1.** Section @@ref:auth@@ : les deux formes de l'en-tête, la remarque sur le premier deux-points, et la
différence entre 401 et 403.
""",
    """
**Hint 2.**

- `request.headers.get("Authorization")` is `None` when there is no header.
- `text.partition(" ")` and `text.partition(":")` cut at the **first** one; `split(":")` would cut a password in three.
- `base64.b64decode()` and `.decode()` raise a `ValueError` (or one of its kinds) on nonsense: this is a 401, not a 500.
- A token that was given is kept with its owner **and** the time of its end, `time.time() + lifetime`.
- `expires_in` is a number, not a text.
- An unknown token and one that is over get the same answer: 401 with `Bearer`. A good token of the wrong person: 403,
  without `WWW-Authenticate`.
""": """
**Indice 2.**

- `request.headers.get("Authorization")` vaut `None` quand il n'y a pas d'en-tête.
- `text.partition(" ")` et `text.partition(":")` coupent au **premier** ; `split(":")` couperait un mot de passe en
  trois.
- `base64.b64decode()` et `.decode()` lèvent une `ValueError` (ou une de ses variantes) sur du texte absurde : c'est un
  401, pas un 500.
- Un jeton donné est retenu avec son propriétaire **et** l'heure de sa fin, `time.time() + lifetime`.
- `expires_in` est un nombre, pas un texte.
- Un jeton inconnu et un jeton périmé reçoivent la même réponse : 401 avec `Bearer`. Un bon jeton de la mauvaise
  personne : 403, sans `WWW-Authenticate`.
""",
    """
**Hint 3.** The functions of `gate.py`:
""": """
**Indice 3.** Les fonctions de `gate.py` :
""",
    """
**Solution.** The functions of `gate.py`:
""": """
**Solution.** Les fonctions de `gate.py` :
""",
    """
On a real site the passwords would be hashed, and compared with `hmac.compare_digest()`, in constant time.
""": """
Sur un vrai site, les mots de passe seraient hachés, et comparés avec `hmac.compare_digest()`, en temps constant.
""",
    "members.py: two members sign in and see their own page; nobody else gets in": "members.py : deux membres se connectent et voient leur propre page ; personne d'autre n'entre",
    "members.py: the attributes of the cookie: every page, its life, not for scripts, "
                                     "not from other sites": "members.py : les attributs du cookie : toutes les pages, sa durée de vie, pas pour les scripts, pas depuis un autre site",
    "members.py: the value of the cookie cannot be guessed and tells nothing": "members.py : la valeur du cookie ne se devine pas et ne dit rien",
    "members.py: after the sign-out a copy of the cookie is worth nothing; the other "
                                     "device stays signed in": "members.py : après la déconnexion, une copie du cookie ne vaut plus rien ; l'autre appareil reste connecté",
    "gate.py: the right names and passwords pass, everything else gets a 401 that says "
                                 "what is wanted": "gate.py : les bons noms et mots de passe passent, tout le reste reçoit un 401 qui dit ce qui est demandé",
    "gate.py: a token works for its time, 401 without a good one, 403 without the right": "gate.py : un jeton marche le temps prévu, 401 sans un bon jeton, 403 sans le droit",
    "Part 4 — Caches": "Partie 4 — Les caches",
    "fresh.sh: download only what changed": "fresh.sh : ne télécharger que ce qui a changé",
    """
Section @@ref:caches@@. `http://news.{domain}/report` has an `ETag`. Write `fresh.sh`, with `curl`, so that a copy of
it is always right and seldom downloaded.

| command | what must happen |
|---|---|
| `./fresh.sh http://news.{domain}/report /tmp/report` | the file is there, with `/tmp/report.etag` |
| the same again | the server answers 304, the file stays |
| `curl -X POST http://news.{domain}/report/change`, then the same | the new report |
| `curl -X POST http://news.{domain}/report/break`, then the same | an error 500: a message, a status other than 0 |
| `rm /tmp/report`, then the same | the file is back |

After the error the file must be **as it was**, and the next run must work again.
""": """
Section @@ref:caches@@. `http://news.{domain}/report` a un `ETag`. Écrivez `fresh.sh`, avec `curl`, pour qu'une copie de
ce rapport soit toujours juste et rarement téléchargée.

| commande | ce qui doit se passer |
|---|---|
| `./fresh.sh http://news.{domain}/report /tmp/report` | le fichier est là, avec `/tmp/report.etag` |
| la même encore | le serveur répond 304, le fichier reste |
| `curl -X POST http://news.{domain}/report/change`, puis la même | le nouveau rapport |
| `curl -X POST http://news.{domain}/report/break`, puis la même | une erreur 500 : un message, un code de retour autre que 0 |
| `rm /tmp/report`, puis la même | le fichier est revenu |

Après l'erreur, le fichier doit être **tel qu'il était**, et l'exécution suivante doit marcher de nouveau.
""",
    """
**Hint 1.** The last paragraph of section @@ref:caches@@ has the two options of `curl` and the two traps.
""": """
**Indice 1.** Le dernier paragraphe de la section @@ref:caches@@ donne les deux options de `curl` et les deux pièges.
""",
    """
**Hint 2.**

- `curl -v` shows whether the request carries `If-None-Match`, and the 304.
- Without `-f`, the page of an error 500 takes the place of your file.
- Download into `"$file.new"`, and `mv` it when all went well. The same for the ETag: an ETag that is newer than its
  file is the worst case, the script would never download again.
- After a 304 the new file does not exist, or is empty: do not move it. The option `-w` can print the status.
- When the file is gone, the ETag must go too: with a 304 you would get nothing.
""": """
**Indice 2.**

- `curl -v` montre si la requête porte `If-None-Match`, et le 304.
- Sans `-f`, la page d'une erreur 500 prend la place de votre fichier.
- Téléchargez dans `"$file.new"`, et déplacez-le avec `mv` quand tout s'est bien passé. De même pour l'ETag : un ETag
  plus récent que son fichier est le pire des cas, le script ne téléchargerait plus jamais.
- Après un 304, le nouveau fichier n'existe pas, ou est vide : ne le déplacez pas. L'option `-w` peut afficher le
  statut.
- Quand le fichier a disparu, l'ETag doit partir aussi : avec un 304, vous n'auriez rien.
""",
    """
**Hint 3.** What comes after `file=$2`:
""": """
**Indice 3.** Ce qui vient après `file=$2` :
""",
    """
**Solution.** What comes after `file=$2`:
""": """
**Solution.** Ce qui vient après `file=$2` :
""",
    """
The simplest attempt, `curl --etag-compare X --etag-save X -o FILE`, does well until the first error: the page of the
500 replaces the file, its old ETag stays, and the next runs get a 304 for a file that is wrong.
""": """
L'essai le plus simple, `curl --etag-compare X --etag-save X -o FICHIER`, convient jusqu'à la première erreur : la page
du 500 remplace le fichier, son ancien ETag reste, et les exécutions suivantes reçoivent un 304 pour un fichier faux.
""",
    "cached.py: what the caches may do": "cached.py : ce que les caches peuvent faire",
    """
Section @@ref:caches@@, now on the side of the server. Read the top of `cached.py`, then write `version()`, `names()`
and `answer()`. Start it with a page: `./cached.py 9000 page.html`.

1. `GET /`: the content of the file, read again each time, with its ETag. Try `curl -i`, then
   `curl -i -H 'If-None-Match: THE_ETAG'` (with its double quotes), then change the file and ask again.
2. The three policies of `Cache-Control`: the page `/`, the script `{script}`, the page `/me`.
3. `PUT /` with `If-Match`: 204, 412 or 428.

`try-server cached 9000` plays a cache, then two people who change the page at the same time.
""": """
Section @@ref:caches@@, cette fois du côté du serveur. Lisez le haut de `cached.py`, puis écrivez `version()`, `names()`
et `answer()`. Lancez-le avec une page : `./cached.py 9000 page.html`.

1. `GET /` : le contenu du fichier, relu à chaque fois, avec son ETag. Essayez `curl -i`, puis
   `curl -i -H 'If-None-Match: L_ETAG'` (avec ses guillemets doubles), puis changez le fichier et redemandez.
2. Les trois politiques de `Cache-Control` : la page `/`, le script `{script}`, la page `/me`.
3. `PUT /` avec `If-Match` : 204, 412 ou 428.

`try-server cached 9000` joue un cache, puis deux personnes qui modifient la page en même temps.
""",
    """
**Hint 1.** Section @@ref:caches@@: the table of `Cache-Control`, the exchange with `If-None-Match`, *The usual
recipe*, and the paragraph on `If-Match`.
""": """
**Indice 1.** Section @@ref:caches@@ : le tableau de `Cache-Control`, l'échange avec `If-None-Match`, *La recette
habituelle*, et le paragraphe sur `If-Match`.
""",
    """
**Hint 2.**

- The double quotes are part of the ETag: `ETag: "abc"`.
- The time or the size of the file is not a good version: two changes in one second, or of the same length, look the
  same. A hash of the content is.
- `If-None-Match` may name several versions, with or without `W/`: look for the quoted texts, `re.findall()`.
- A 304 repeats `ETag` and `Cache-Control`; `web.py` leaves out the body.
- *May keep it, but must ask*: this is `no-cache`, not `no-store`. For `/me`, another line of the table.
- For the `PUT`, read the version, compare and write **inside** `with lock:`, or two people pass at the same time.
""": """
**Indice 2.**

- Les guillemets doubles font partie de l'ETag : `ETag: "abc"`.
- L'heure ou la taille du fichier n'est pas une bonne version : deux changements dans la même seconde, ou de même
  longueur, se ressemblent. Une empreinte du contenu en est une.
- `If-None-Match` peut citer plusieurs versions, avec ou sans `W/` : cherchez les textes entre guillemets,
  `re.findall()`.
- Un 304 répète `ETag` et `Cache-Control` ; `web.py` omet le corps.
- *Peut la garder, mais doit demander* : c'est `no-cache`, pas `no-store`. Pour `/me`, une autre ligne du tableau.
- Pour le `PUT`, lisez la version, comparez et écrivez **à l'intérieur** de `with lock:`, sinon deux personnes passent
  en même temps.
""",
    """
**Hint 3.** The functions of `cached.py`:
""": """
**Indice 3.** Les fonctions de `cached.py` :
""",
    """
**Solution.** The functions of `cached.py`:
""": """
**Solution.** Les fonctions de `cached.py` :
""",
    """
For the page, `max-age=0` is accepted as well as `no-cache`; for `/me`, `private` alone or with a `max-age`, and
`no-store`.
""": """
Pour la page, `max-age=0` est accepté aussi bien que `no-cache` ; pour `/me`, `private` seul ou avec un `max-age`, et
`no-store`.
""",
    "fresh.sh: the second run sends the ETag it has, and the file stays right": "fresh.sh : la seconde exécution envoie l'ETag qu'elle a, et le fichier reste juste",
    "fresh.sh: a new version replaces the file, an error does not and is told, a file "
                                    "that is gone comes back": "fresh.sh : une nouvelle version remplace le fichier, une erreur non et elle est dite, un fichier disparu revient",
    "cached.py: the page with an ETag that changes with its content, and only then": "cached.py : la page avec un ETag qui change avec son contenu, et seulement alors",
    "cached.py: 304 without a body for the present version, however it is named; 200 for "
                                 "another one": "cached.py : 304 sans corps pour la version actuelle, de quelque façon qu'elle soit citée ; 200 pour une autre",
    "cached.py: the script may be kept for a year by everybody": "cached.py : le script peut être gardé un an par tout le monde",
    "cached.py: the page may be kept, and must be asked for again each time": "cached.py : la page peut être gardée, et doit être redemandée à chaque fois",
    "cached.py: no shared cache may keep the page of one person": "cached.py : aucun cache partagé ne peut garder la page d'une seule personne",
    "cached.py: a change made on an old version is refused, one without a version too": "cached.py : une modification faite sur une ancienne version est refusée, une autre sans version aussi",
    "Part 5 — Pages of another site": "Partie 5 — Les pages d'un autre site",
    "cors.py: who may read, and what": "cors.py : qui peut lire, et quoi",
    """
Section @@ref:cors@@. `cors.py` has an API that works: `api()`. Pages of two other sites must be able to use it, and
nobody else's. Write `answer()`; the top of the file says what is allowed.

`dev` has three more names, `{first}`, `{second}` and `{other}`: with them you see what a browser does. In two
terminals:

```
./cors.py 9000
python3 -m http.server 8000 -d pages
```

then `firefox-esr http://{first}:8000 http://{other}:8000 &`: the same page twice, from an origin that is allowed and
from one that is not. Its buttons call your server. When something is refused, the console (F12) gives the reason, and
the tab *Network* the headers.

1. Reading: `GET /stock` and `GET /stock/none` (a 404) from both allowed origins; from the others the browser must
   refuse.
2. The question before a `PUT`: `OPTIONS`, with the header `{token}`. No `DELETE`.
3. The cookies: `GET /me` with the box ticked.
4. The script of the page reads the header `{exposed}`.
5. What the caches must know, in **every** answer, also to those who are refused and to those who send no `Origin`.

`try-server cors 9000` plays pages of many origins, some of which look like the right ones.
""": """
Section @@ref:cors@@. `cors.py` a une API qui marche : `api()`. Les pages de deux autres sites doivent pouvoir s'en
servir, et celles de personne d'autre. Écrivez `answer()` ; le haut du fichier dit ce qui est autorisé.

`dev` a trois noms de plus, `{first}`, `{second}` et `{other}` : avec eux, vous voyez ce que fait un navigateur. Dans
deux terminaux :

```
./cors.py 9000
python3 -m http.server 8000 -d pages
```

puis `firefox-esr http://{first}:8000 http://{other}:8000 &` : deux fois la même page, depuis une origine autorisée et
depuis une autre qui ne l'est pas. Ses boutons appellent votre serveur. Quand quelque chose est refusé, la console (F12)
donne la raison, et l'onglet *Network* les en-têtes.

1. Lire : `GET /stock` et `GET /stock/none` (un 404) depuis les deux origines autorisées ; depuis les autres, le
   navigateur doit refuser.
2. La question avant un `PUT` : `OPTIONS`, avec l'en-tête `{token}`. Pas de `DELETE`.
3. Les cookies : `GET /me` avec la case cochée.
4. Le script de la page lit l'en-tête `{exposed}`.
5. Ce que les caches doivent savoir, dans **chaque** réponse, y compris à ceux qui sont refusés et à ceux qui n'envoient
   pas d'`Origin`.

`try-server cors 9000` joue des pages de nombreuses origines, dont certaines ressemblent aux bonnes.
""",
    """
**Hint 1.** Section @@ref:cors@@: a table for the answers that are read, an example of the question `OPTIONS`, and the
four usual mistakes.
""": """
**Indice 1.** Section @@ref:cors@@ : un tableau pour les réponses que l'on lit, un exemple de la question `OPTIONS`, et
les quatre erreurs habituelles.
""",
    """
**Hint 2.**

- `api(request)` returns an `Answer` whose `headers` is a list of pairs: add yours, for a 404 as for a 200.
- `Access-Control-Allow-Origin` holds **one** origin, the one of the request, once you have found it in `ALLOWED`.
  With the cookies `*` is refused.
- An origin that is not allowed gets the normal answer without these headers: it is the browser that hides it.
- `OPTIONS` never reaches `api()`: answer 204 yourself, with the methods and the headers allowed.
- The case of the names of headers does not matter, the one of the methods does.
- `Vary: Origin` does not depend on anything: put it first, outside every `if`.
""": """
**Indice 2.**

- `api(request)` renvoie une `Answer` dont `headers` est une liste de couples : ajoutez les vôtres, pour un 404 comme
  pour un 200.
- `Access-Control-Allow-Origin` contient **une seule** origine, celle de la requête, une fois que vous l'avez trouvée
  dans `ALLOWED`. Avec les cookies, `*` est refusé.
- Une origine qui n'est pas autorisée reçoit la réponse normale sans ces en-têtes : c'est le navigateur qui la cache.
- `OPTIONS` n'arrive jamais jusqu'à `api()` : répondez 204 vous-même, avec les méthodes et les en-têtes autorisés.
- La casse des noms d'en-têtes est sans importance, celle des méthodes compte.
- `Vary: Origin` ne dépend de rien : mettez-le en premier, en dehors de tout `if`.
""",
    """
**Hint 3.** The function of `cors.py`:
""": """
**Indice 3.** La fonction de `cors.py` :
""",
    """
**Solution.** The function of `cors.py`:
""": """
**Solution.** La fonction de `cors.py` :
""",
    """
The evaluation plays a browser that follows the rules of the Fetch standard. The pages `http://{first}` (port 80) and
`http://{first}:8000.evil.example` are among the origins that must be refused.
""": """
L'évaluation joue un navigateur qui suit les règles de la norme Fetch. Les pages `http://{first}` (port 80) et
`http://{first}:8000.evil.example` font partie des origines à refuser.
""",
    "the pages of both origins read the stock, and the errors too": "les pages des deux origines lisent le stock, et les erreurs aussi",
    "the pages of any other origin read nothing, even when the name looks right": "les pages de toute autre origine ne lisent rien, même quand le nom ressemble au bon",
    "PUT with JSON and the header is allowed, DELETE is not, and other origins cannot "
                                     "write": "PUT avec du JSON et l'en-tête est autorisé, DELETE ne l'est pas, et les autres origines ne peuvent pas écrire",
    "the pages of the allowed origins may send the cookies of the visitor": "les pages des origines autorisées peuvent envoyer les cookies du visiteur",
    "every answer says that it depends on the origin": "chaque réponse dit qu'elle dépend de l'origine",
    "the scripts of the pages can read the header with the sum": "les scripts des pages peuvent lire l'en-tête qui porte la somme",
    "Part 6 — A client that copes": "Partie 6 — Un client robuste",
    "harvest.py: a list in pages, a server in trouble": "harvest.py : une liste en pages, un serveur en difficulté",
    """
Section @@ref:retry@@. `http://news.{domain}/records` is a list in three pages, on a server that has troubles: look at
it first with `curl -i`, and follow its links by hand. Read the top of `harvest.py`, then write `get()` and
`following()`.

| command | what must happen |
|---|---|
| `./harvest.py http://news.{domain}/records` | every name once, in order, status 0 |
| `./harvest.py http://news.{domain}/records/gone` | a message and status {refused}, at once |
| `time ./harvest.py http://news.{domain}/records/down` | {tries} requests, a message, status {given_up} |

In the first case the server answers 429, then 503, then cuts an answer in the middle, before all goes well.
""": """
Section @@ref:retry@@. `http://news.{domain}/records` est une liste en trois pages, sur un serveur qui a des ennuis :
regardez-la d'abord avec `curl -i`, et suivez ses liens à la main. Lisez le haut de `harvest.py`, puis écrivez `get()`
et `following()`.

| commande | ce qui doit se passer |
|---|---|
| `./harvest.py http://news.{domain}/records` | chaque nom une seule fois, dans l'ordre, code de retour 0 |
| `./harvest.py http://news.{domain}/records/gone` | un message et le code de retour {refused}, tout de suite |
| `time ./harvest.py http://news.{domain}/records/down` | {tries} requêtes, un message, le code de retour {given_up} |

Dans le premier cas, le serveur répond 429, puis 503, puis coupe une réponse au milieu, avant que tout aille bien.
""",
    """
**Hint 1.** Section @@ref:retry@@: the table of what may be asked again, the one of the exceptions of Python, and the
paragraph on lists in pages.
""": """
**Indice 1.** Section @@ref:retry@@ : le tableau de ce que l'on peut redemander, celui des exceptions de Python, et le
paragraphe sur les listes en pages.
""",
    """
**Hint 2.**

- `urlopen(url, timeout=SILENCE)`; without the time-out, a silent server stops your program for ever.
- Read the whole body **inside** the `try`: an answer that is cut raises its exception in `read()`, and `IncompleteRead`
  is not an `OSError`.
- Catch `HTTPError` first. 429: the delay is the one of `Retry-After`. 4xx: `raise Stop({refused}, ...)`. 5xx: like a
  server that does not answer.
- The tries are counted for each page, and there is no delay after the last one.
- The same page must not be printed twice: `main()` prints a page once `get()` has returned it whole.
- `following()`: there are several links in the header; `re.findall()` finds them with their `rel`, `urljoin()` makes
  the address complete.
""": """
**Indice 2.**

- `urlopen(url, timeout=SILENCE)` ; sans le délai d'attente, un serveur muet bloque votre programme indéfiniment.
- Lisez le corps entier **à l'intérieur** du `try` : une réponse coupée lève son exception dans `read()`, et
  `IncompleteRead` n'est pas une `OSError`.
- Attrapez d'abord `HTTPError`. 429 : le délai est celui de `Retry-After`. 4xx : `raise Stop({refused}, ...)`. 5xx :
  comme un serveur qui ne répond pas.
- Les essais se comptent page par page, et il n'y a pas de délai après le dernier.
- Une même page ne doit pas être affichée deux fois : `main()` affiche une page quand `get()` l'a renvoyée entière.
- `following()` : il y a plusieurs liens dans l'en-tête ; `re.findall()` les trouve avec leur `rel`, `urljoin()`
  complète l'adresse.
""",
    """
**Hint 3.** The functions of `harvest.py`:
""": """
**Indice 3.** Les fonctions de `harvest.py` :
""",
    """
**Solution.** The functions of `harvest.py`:
""": """
**Solution.** Les fonctions de `harvest.py` :
""",
    """
The evaluation measures the time between two requests: at least the `Retry-After`, and delays that grow. A random part
added to them is accepted.
""": """
L'évaluation mesure le temps entre deux requêtes : au moins le `Retry-After`, et des délais qui grandissent. Une part de
hasard en plus est acceptée.
""",
    "order.py: once, not twice": "order.py : une fois, pas deux",
    """
Section @@ref:retry@@, the paragraph *And a `POST`?*. `http://news.{domain}/orders` takes orders, and often loses its
answer **after** having taken one. `GET` on the same address shows the last orders.

Try it first by hand: `curl --json '{{"item": "{item}"}}' http://news.{domain}/orders` once or twice, then look at the
list. Then write `order.py`: `./order.py http://news.{domain}/orders {item}` prints one number, and the list holds one
more order, whatever happened on the way. An `ITEM` that does not exist: status {refused}, at once.
""": """
Section @@ref:retry@@, le paragraphe *Et un `POST` ?*. `http://news.{domain}/orders` prend des commandes, et perd
souvent sa réponse **après** en avoir pris une. `GET` sur la même adresse montre les dernières commandes.

Essayez d'abord à la main : `curl --json '{{"item": "{item}"}}' http://news.{domain}/orders` une ou deux fois, puis
regardez la liste. Écrivez ensuite `order.py` : `./order.py http://news.{domain}/orders {item}` affiche un seul nombre,
et la liste contient une commande de plus, quoi qu'il se soit passé en chemin. Un `ITEM` qui n'existe pas : le code de
retour {refused}, tout de suite.
""",
    """
**Hint 1.** Section @@ref:retry@@: how the server knows that two requests are the same order. The delays and the
exceptions are those of `harvest.py`.
""": """
**Indice 1.** Section @@ref:retry@@ : comment le serveur sait que deux requêtes sont la même commande. Les délais et les
exceptions sont ceux de `harvest.py`.
""",
    """
**Hint 2.**

- `uuid.uuid4()` gives a random name. Draw it **once**, before the loop: a new one per request would be a new order each
  time, and a fixed one would make tomorrow's order the same as today's.
- `urllib.request.Request(url, data, headers, method="POST")`; the data are bytes, `json.dumps(...).encode()`.
- A lost answer is a `RemoteDisconnected`, which is a `ConnectionError`, thus an `OSError`.
- Print only the number, on the standard output; the messages go to the standard error.
""": """
**Indice 2.**

- `uuid.uuid4()` donne un nom aléatoire. Tirez-le **une seule fois**, avant la boucle : un nouveau à chaque requête
  ferait à chaque fois une nouvelle commande, et un nom fixe confondrait la commande de demain avec celle d'aujourd'hui.
- `urllib.request.Request(url, data, headers, method="POST")` ; les données sont des octets, `json.dumps(...).encode()`.
- Une réponse perdue est une `RemoteDisconnected`, qui est une `ConnectionError`, donc une `OSError`.
- N'affichez que le nombre, sur la sortie standard ; les messages vont sur la sortie d'erreur.
""",
    """
**Hint 3.** The function of `order.py`:
""": """
**Indice 3.** La fonction de `order.py` :
""",
    """
**Solution.** The function of `order.py`:
""": """
**Solution.** La fonction de `order.py` :
""",
    "harvest.py: every record once, in order, by the links of the server": "harvest.py : chaque enregistrement une seule fois, dans l'ordre, par les liens du serveur",
    "harvest.py: waits as long as a 429 says, then goes on": "harvest.py : attend autant que le dit un 429, puis continue",
    "harvest.py: gets over a 503, a silence and a cut answer; gives up after the last "
                                    "try, with growing delays": "harvest.py : surmonte un 503, un silence et une réponse coupée ; abandonne après le dernier essai, avec des délais qui grandissent",
    "harvest.py: does not ask again after a 404": "harvest.py : ne redemande pas après un 404",
    "order.py: one order, however many times it is sent; another one at the next run": "order.py : une seule commande, quel que soit le nombre d'envois ; une autre à l'exécution suivante",
    "Part 7 — Three programs to repair": "Partie 7 — Trois programmes à réparer",
    "Ticket 1: repair/guestbook.py": "Ticket 1 : repair/guestbook.py",
    """
Section @@ref:look@@. The three programs of `repair/` were written by somebody who has left, without `web.py`. Each
one has **one fault**, against HTTP and not against Python. Look at the exchange first, then change as little as you
can.

`guestbook.py PORT` is a guest book. The user writes:

""": """
Section @@ref:look@@. Les trois programmes de `repair/` ont été écrits par quelqu'un qui est parti, sans `web.py`.
Chacun a **un seul défaut**, contre HTTP et non contre Python. Observez d'abord l'échange, puis modifiez le moins
possible.

`guestbook.py PORT` est un livre d'or. L'utilisateur écrit :

""",
    """

Start it on `dev`, `./repair/guestbook.py 9000`, and sign it in Firefox or with `curl`. `try-server guestbook 9000`
plays visitors and a robot.
""": """

Lancez-le sur `dev`, `./repair/guestbook.py 9000`, et signez-le dans Firefox ou avec `curl`. `try-server guestbook 9000`
joue des visiteurs et un robot.
""",
    """
**Hint 1.** Sections @@ref:methods@@, @@ref:body@@ and @@ref:forms@@. `curl -i` shows what the program sends, whatever
its code says.
""": """
**Indice 1.** Sections @@ref:methods@@, @@ref:body@@ et @@ref:forms@@. `curl -i` montre ce qu'envoie le programme, quoi
que dise son code.
""",
    """
**Hint 2.** """: """
**Indice 2.** """,
    """
**Hint 3.** """: """
**Indice 3.** """,
    """
**Solution.** """: """
**Solution.** """,
    "Ticket 2: repair/files.py": "Ticket 2 : repair/files.py",
    """
`files.py PORT DIRECTORY` serves the files of a directory. The user writes:

""": """
`files.py PORT DIRECTORY` sert les fichiers d'un répertoire. L'utilisateur écrit :

""",
    """

Start it with the files that are given, `./repair/files.py 9000 samples`, and open `http://localhost:9000/`.
`try-server files 9000` asks for each of them.
""": """

Lancez-le avec les fichiers donnés, `./repair/files.py 9000 samples`, et ouvrez `http://localhost:9000/`.
`try-server files 9000` demande chacun d'eux.
""",
    """
**Hint 1.** Sections @@ref:status@@ and @@ref:body@@. Compare the headers with the file, and with what the user says.
""": """
**Indice 1.** Sections @@ref:status@@ et @@ref:body@@. Comparez les en-têtes avec le fichier, et avec ce que dit
l'utilisateur.
""",
    "Ticket 3: repair/notify.py": "Ticket 3 : repair/notify.py",
    """
`notify.py URL TEXT` sends a message to a service and prints its answer. The user writes:

""": """
`notify.py URL TEXT` envoie un message à un service et affiche sa réponse. L'utilisateur écrit :

""",
    """

The service is at `http://news.{domain}/hooks/1`: try `./repair/notify.py http://news.{domain}/hooks/1 hello`.
""": """

Le service est à l'adresse `http://news.{domain}/hooks/1` : essayez
`./repair/notify.py http://news.{domain}/hooks/1 hello`.
""",
    """
**Hint 1.** Sections @@ref:status@@ and @@ref:body@@. This time the program is the client: `curl -v` shows what the
service answers to a client that does it right.
""": """
**Indice 1.** Sections @@ref:status@@ et @@ref:body@@. Cette fois, le programme est le client : `curl -v` montre ce que
le service répond à un client qui s'y prend bien.
""",
    "guestbook.py: a reload adds nothing, a robot deletes nothing, the page is "
                                       "whole; signing and deleting still work": "guestbook.py : recharger n'ajoute rien, un robot ne supprime rien, la page est entière ; signer et supprimer marchent toujours",
    "files.py: every file with its type, 404 for the others, no body after a HEAD": "files.py : chaque fichier avec son type, 404 pour les autres, pas de corps après un HEAD",
    "notify.py: the message arrives where the service has moved, its answer can be "
                                    "read, a failure is told": "notify.py : le message arrive là où le service a déménagé, sa réponse est lisible, un échec est signalé",
    "Bonus — A conversation: WebSocket": "Bonus — Une conversation : WebSocket",
    "ws.py: the frames by hand": "ws.py : les trames à la main",
    """
Section @@ref:ws@@. Write the functions of `ws.py`. To the text `hello` the server answers `{word} olleh`.

Try it with the page of part 5: `python3 -m http.server 8000 -d pages`, then `firefox-esr http://localhost:8000 &` and
the button *open /chat*. `try-server ws 9000` sends short and long texts, a ping and a close, and shows the frames.
""": """
Section @@ref:ws@@. Écrivez les fonctions de `ws.py`. Au texte `hello`, le serveur répond `{word} olleh`.

Essayez-le avec la page de la partie 5 : `python3 -m http.server 8000 -d pages`, puis
`firefox-esr http://localhost:8000 &` et le bouton *open /chat*. `try-server ws 9000` envoie des textes courts et longs,
un ping et un close, et montre les trames.
""",
    """
**Hint 1.** Section @@ref:ws@@ has the opening exchange, the layout of a frame, and the two frames of `Hello`: test
`read_frame()` and `write_frame()` with them.
""": """
**Indice 1.** La section @@ref:ws@@ donne l'échange d'ouverture, la disposition d'une trame, et les deux trames de
`Hello` : essayez `read_frame()` et `write_frame()` avec elles.
""",
    """
**Hint 2.**

- `accept()`: `hashlib.sha1(...).digest()`, not `hexdigest()`, then `base64.b64encode()`.
- 101 needs the three headers `Upgrade`, `Connection` and `Sec-WebSocket-Accept`.
- `head[0] & 0x0F` is the kind, `head[1] & 0x7F` the size. When it is 126, `int.from_bytes(connection.read(2), "big")`.
- `connection.read(2)` returns less than 2 bytes when the client is gone: end the loop.
- Decode the text before you turn it backwards: turned as bytes, an accent breaks.
- The answer of a server has no mask, and the size of a long one is written on 3 bytes: 126, then 2 bytes.
""": """
**Indice 2.**

- `accept()` : `hashlib.sha1(...).digest()`, pas `hexdigest()`, puis `base64.b64encode()`.
- 101 a besoin des trois en-têtes `Upgrade`, `Connection` et `Sec-WebSocket-Accept`.
- `head[0] & 0x0F` est le genre, `head[1] & 0x7F` la taille. Quand elle vaut 126 :
  `int.from_bytes(connection.read(2), "big")`.
- `connection.read(2)` renvoie moins de 2 octets quand le client est parti : terminez la boucle.
- Décodez le texte avant de le retourner : retourné octet par octet, un accent se casse.
- La réponse d'un serveur n'a pas de masque, et la taille d'un long texte s'écrit sur 3 octets : 126, puis 2 octets.
""",
    """
**Hint 3.** The functions of `ws.py`:
""": """
**Indice 3.** Les fonctions de `ws.py` :
""",
    """
**Solution.** The functions of `ws.py`:
""": """
**Solution.** Les fonctions de `ws.py` :
""",
    "the connection is opened with the right proof": "la connexion s'ouvre avec la bonne preuve",
    "texts of every size are answered, one frame each, without a mask": "des textes de toutes tailles reçoivent une réponse, une trame chacun, sans masque",
    "a pong for a ping, a close for a close, then the end of the connection": "un pong pour un ping, un close pour un close, puis la fin de la connexion",
    "Bonus — A file in several times": "Bonus — Un fichier en plusieurs fois",
    "ranges.py: the part that is missing": "ranges.py : le morceau qui manque",
    """
Section @@ref:ranges@@. Write `place()` and `answer()` of `ranges.py`. Then cut a download and let `curl` finish it:

```
curl -s localhost:9000/file | head -c 700 > part
curl -C - -o part localhost:9000/file && wc -c part
```

`curl -i -r 0-99`, `-r 1700-`, `-r -70` and `-r 5000-` show the four cases. `try-server ranges 9000` tries them, and
`If-Range`.
""": """
Section @@ref:ranges@@. Écrivez `place()` et `answer()` de `ranges.py`. Ensuite, coupez un téléchargement et laissez
`curl` le finir :

```
curl -s localhost:9000/file | head -c 700 > part
curl -C - -o part localhost:9000/file && wc -c part
```

`curl -i -r 0-99`, `-r 1700-`, `-r -70` et `-r 5000-` montrent les quatre cas. `try-server ranges 9000` les essaie,
ainsi que `If-Range`.
""",
    """
**Hint 1.** Section @@ref:ranges@@, and the list at the top of the file.
""": """
**Indice 1.** Section @@ref:ranges@@, et la liste en haut du fichier.
""",
    """
**Hint 2.**

- Both ends count: `bytes=0-99` is `CONTENT[0:100]`.
- `re.fullmatch(r"bytes=(\\d*)-(\\d*)", header)` reads every form; `bytes=-` alone is not one of them.
- `bytes=-70` is not "from 0 to 70".
- The last byte is never larger than `size - 1`, also in `Content-Range`.
- 416 has a `Content-Range` too, with a star in place of the two numbers.
- `If-Range` with another version: forget `Range`, 200 and everything.
""": """
**Indice 2.**

- Les deux bouts comptent : `bytes=0-99`, c'est `CONTENT[0:100]`.
- `re.fullmatch(r"bytes=(\\d*)-(\\d*)", header)` lit toutes les formes ; `bytes=-` seul n'en est pas une.
- `bytes=-70` ne veut pas dire « de 0 à 70 ».
- Le dernier octet ne dépasse jamais `size - 1`, dans `Content-Range` non plus.
- 416 a aussi un `Content-Range`, avec une étoile à la place des deux nombres.
- `If-Range` avec une autre version : oubliez `Range`, 200 et tout le fichier.
""",
    """
**Hint 3.** The functions of `ranges.py`:
""": """
**Indice 3.** Les fonctions de `ranges.py` :
""",
    """
**Solution.** The functions of `ranges.py`:
""": """
**Solution.** Les fonctions de `ranges.py` :
""",
    "the whole file, and every form of range with the right bytes and Content-Range": "le fichier entier, et toutes les formes d'intervalle avec les bons octets et le bon Content-Range",
    "416 and the size for a place after the end": "416 et la taille pour une position au-delà de la fin",
    "If-Range: the part of the same version, the whole file of another one": "If-Range : le morceau de la même version, le fichier entier d'une autre",
    "Bonus — News as they come": "Bonus — Des nouvelles au fil de l'eau",
    "events.py: an answer that never ends": "events.py : une réponse qui ne finit jamais",
    """
Section @@ref:events@@. Write `event()`, `stream()` and `answer()` of `events.py`. In one terminal
`curl -N localhost:9000/news`, in another one `curl -d 'the first news' localhost:9000/publish`: it appears at once.

In Firefox, `http://localhost:9000/` is a page that listens; the program gives it. Stop the server while the page
listens, then start it again: Firefox comes back by itself after some seconds, with `Last-Event-ID` (F12, tab
*Network*). Your new server has forgotten the old news and counts from 1 again: this page shows a news only when its
number is larger than the last one that it saw. `try-server events 9000` listens, leaves, and comes back.
""": """
Section @@ref:events@@. Écrivez `event()`, `stream()` et `answer()` de `events.py`. Dans un terminal,
`curl -N localhost:9000/news`, dans un autre `curl -d 'the first news' localhost:9000/publish` : la nouvelle apparaît
aussitôt.

Dans Firefox, `http://localhost:9000/` est une page qui écoute ; c'est le programme qui la donne. Arrêtez le serveur
pendant que la page écoute, puis relancez-le : Firefox revient de lui-même après quelques secondes, avec `Last-Event-ID`
(F12, onglet *Network*). Votre nouveau serveur a oublié les anciennes nouvelles et recompte à partir de 1 : cette page
n'affiche une nouvelle que si son numéro est plus grand que le dernier qu'elle a vu. `try-server events 9000` écoute,
part et revient.
""",
    """
**Hint 1.** Section @@ref:events@@: the lines of an event, and the last paragraph for Python.
""": """
**Indice 1.** Section @@ref:events@@ : les lignes d'un événement, et le dernier paragraphe pour Python.
""",
    """
**Hint 2.**

- One `data:` line per line of the text, and an empty line at the end of each event: without it the browser waits.
- `news[last]` is the event number `last + 1`: the numbers begin at 1.
- `with changed: changed.wait_for(lambda: len(news) > last)` sleeps until there is something; `/publish` calls
  `changed.notify_all()`, also inside `with changed:`.
- Do the `yield` **outside** the `with`: a page that reads slowly would stop everybody.
- `request.headers.get("Last-Event-ID")` is a text, or `None`.
""": """
**Indice 2.**

- Une ligne `data:` par ligne du texte, et une ligne vide à la fin de chaque événement : sans elle, le navigateur
  attend.
- `news[last]` est l'événement numéro `last + 1` : les numéros commencent à 1.
- `with changed: changed.wait_for(lambda: len(news) > last)` dort jusqu'à ce qu'il y ait quelque chose ; `/publish`
  appelle `changed.notify_all()`, lui aussi à l'intérieur de `with changed:`.
- Faites le `yield` **en dehors** du `with` : une page qui lit lentement arrêterait tout le monde.
- `request.headers.get("Last-Event-ID")` est un texte, ou `None`.
""",
    """
**Hint 3.** The functions of `events.py`:
""": """
**Indice 3.** Les fonctions de `events.py` :
""",
    """
**Solution.** The functions of `events.py`:
""": """
**Solution.** Les fonctions de `events.py` :
""",
    "the old news, then each new one as soon as it is published": "les anciennes nouvelles, puis chaque nouvelle dès sa publication",
    "a page that comes back gets what it missed, and nothing twice": "une page qui revient reçoit ce qu'elle a manqué, et rien deux fois",
    "Bonus — One address, several forms": "Bonus — Une adresse, plusieurs formes",
    "speak.py: the language and the size": "speak.py : la langue et la taille",
    """
Section @@ref:negotiation@@. Write `wishes()`, `language()` and `answer()` of `speak.py`.

| command | answer |
|---|---|
| `curl -i localhost:9000/` | in `{first}`, the first one of `TEXTS` |
| `curl -i -H 'Accept-Language: {second};q=0.3, {third}-CH;q=0.8' localhost:9000/` | in `{third}` |
| `curl -i -H 'Accept-Language: xx, {second};q=0' localhost:9000/` | in `{first}` |
| `curl -v --compressed localhost:9000/` | `Content-Encoding: gzip` in the headers, the text on the screen |

`try-server speak 9000` asks for more.
""": """
Section @@ref:negotiation@@. Écrivez `wishes()`, `language()` et `answer()` de `speak.py`.

| commande | réponse |
|---|---|
| `curl -i localhost:9000/` | en `{first}`, la première de `TEXTS` |
| `curl -i -H 'Accept-Language: {second};q=0.3, {third}-CH;q=0.8' localhost:9000/` | en `{third}` |
| `curl -i -H 'Accept-Language: xx, {second};q=0' localhost:9000/` | en `{first}` |
| `curl -v --compressed localhost:9000/` | `Content-Encoding: gzip` dans les en-têtes, le texte à l'écran |

`try-server speak 9000` en demande davantage.
""",
    """
**Hint 1.** Section @@ref:negotiation@@, the list after the table. The two headers have the same shape: `wishes()` reads
both.
""": """
**Indice 1.** Section @@ref:negotiation@@, la liste après le tableau. Les deux en-têtes ont la même forme : `wishes()`
lit les deux.
""",
    """
**Hint 2.**

- Cut at the commas, then at the semicolon, and `strip()` each piece. No `q`: 1.0.
- `sorted()` keeps the order of those that are equal.
- `nl-BE` → `nl`: `name.partition("-")[0]`.
- `q=0` must be left out, for a language as for gzip.
- `gzip.compress()` takes bytes. The header is `Content-Encoding`; the `Content-Type` stays the one of the text.
- `Vary` names both headers, in every answer, also when nothing was asked for.
""": """
**Indice 2.**

- Coupez aux virgules, puis au point-virgule, et passez chaque morceau par `strip()`. Pas de `q` : 1.0.
- `sorted()` garde l'ordre de ceux qui sont égaux.
- `nl-BE` → `nl` : `name.partition("-")[0]`.
- `q=0` doit être écarté, pour une langue comme pour gzip.
- `gzip.compress()` prend des octets. L'en-tête est `Content-Encoding` ; le `Content-Type` reste celui du texte.
- `Vary` nomme les deux en-têtes, dans chaque réponse, même quand rien n'a été demandé.
""",
    """
**Hint 3.** The functions of `speak.py`:
""": """
**Indice 3.** Les fonctions de `speak.py` :
""",
    """
**Solution.** The functions of `speak.py`:
""": """
**Solution.** Les fonctions de `speak.py` :
""",
    "the language that the client likes best among those that exist, and its name": "la langue que le client préfère parmi celles qui existent, et son nom",
    "compressed only for those who accept it": "compressé seulement pour ceux qui l'acceptent",
    "the answer says on which headers it depends": "la réponse dit de quels en-têtes elle dépend",
}}
