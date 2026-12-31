"""Files for the tests of the HTTP lab (tests/test_webprog.py, tests/lab/test_http_lab.py).

``REQUESTS``: requests written by hand, wrong ones and right ones written in another way.  ``MISTAKES``: the classic
mistakes, each one a change of a right program of the lab, with the grade elements it loses (and no other).  ``OTHERS``:
right programs written in another way, which lose nothing.  The words between ``QQ`` are those of the project
(``fill()`` of the lab).
"""
from pathlib import Path

import webprog

ELEMENTS = {                                    # {file: the grade elements it decides}
    'sync.sh': ('sync_creates', 'sync_updates', 'sync_deletes', 'sync_again', 'sync_fails'),
    'members.py': ('members_session', 'members_cookie', 'members_secret', 'members_logout'),
    'gate.py': ('gate_basic', 'gate_token'),
    'fresh.sh': ('fresh_same', 'fresh_changed'),
    'cached.py': ('cached_etag', 'cached_304', 'cached_script', 'cached_page', 'cached_private', 'cached_match'),
    'cors.py': ('cors_allowed', 'cors_others', 'cors_preflight', 'cors_cookies', 'cors_vary', 'cors_exposed'),
    'harvest.py': ('harvest_pages', 'harvest_wait', 'harvest_again', 'harvest_gone'),
    'order.py': ('order',),
    'ws.py': ('ws_handshake', 'ws_messages', 'ws_control'),
    'ranges.py': ('ranges_parts', 'ranges_refused', 'ranges_changed'),
    'events.py': ('events_live', 'events_back'),
    'speak.py': ('speak_languages', 'speak_encodings', 'speak_vary'),
}
RAW = ('page', 'form', 'two')                   # raw/NAME.http: one element each
REPAIRS = ('guestbook', 'files', 'notify')      # repair/NAME.py: the element repair_NAME


def _line(text, start, line=None):
    """The request with another line in place of the one that starts so; without it by default."""
    lines = text.split('\r\n')
    place = next(number for number, one in enumerate(lines) if one.startswith(start))
    return '\r\n'.join(lines[:place] + ([] if line is None else [line]) + lines[place + 1:])


def _body(text, change):
    """The form with another body, and the length that goes with it."""
    head, body = text.split('\r\n\r\n')
    return _line(head + '\r\n\r\n', 'Content-Length', f'Content-Length: {len(change(body).encode())}') + change(body)


def _decoded(text):
    from urllib.parse import unquote_plus
    return unquote_plus(text)


REQUESTS = {                                    # {file: {label: (right, change)}}
    'page': {
        'LF alone': (False, lambda text: text.replace('\r\n', '\n')),
        'no Host': (False, lambda text: _line(text, 'Host')),
        'the host of the API': (False, lambda text: text.replace('Host: www.', 'Host: api.')),
        'no empty line': (False, lambda text: text[:-2]),
        'the connection stays open': (False, lambda text: _line(text, 'Connection')),
        'the & of a value as it is': (False, lambda text: text.replace('%26', '&')),
        'a space in the target': (False, lambda text: text.replace('+', ' ')),
        'letters that are not ASCII': (False, lambda text: _line(text, 'GET', _decoded(text.split('\r\n')[0])
                                                                 .replace(' & ', '+%26+'))),
        'HTTP/1.0': (False, lambda text: text.replace('HTTP/1.1', 'HTTP/1.0')),
        'a space before the colon': (False, lambda text: text.replace('Host:', 'Host :')),
        'empty': (False, lambda text: ''),
        '%20': (True, lambda text: text.replace('+', '%20')),
        'the absolute form, names in lower case': (
            True, lambda text: text.replace('GET ', 'GET http://' + text.split('Host: ')[1].split('\r\n')[0])
            .replace('Host:', 'host:').replace('Connection: close', 'connection: Close')),
        'other headers, the port': (True, lambda text: text.replace('.example\r\n', '.example:80\r\nAccept: */*\r\n')),
    },
    'form': {
        'a length too small': (False, lambda text: _line(text, 'Content-Length', 'Content-Length: 10')),
        'a length too large': (False, lambda text: _line(text, 'Content-Length', 'Content-Length: 300')),
        'no length': (False, lambda text: _line(text, 'Content-Length')),
        'the length in characters of a body in UTF-8': (
            False, lambda text: _line(text, 'Content-Length', f"Content-Length: {len(_decoded(text.split('=', 1)[1]))}")
            .replace('%C3', '')),
        'the + of a value as it is': (False, lambda text: _body(text, lambda body: body.replace('%2B', '+'))),
        'not said to be a form': (False, lambda text: _line(text, 'Content-Type')),
        'JSON': (False, lambda text: text.replace('application/x-www-form-urlencoded', 'application/json')),
        'GET': (False, lambda text: text.replace('POST', 'GET')),
        'LF alone': (False, lambda text: text.replace('\r\n', '\n')),
        'an editor adds the end of the last line': (True, lambda text: text + '\r\n'),
        'a charset, %20': (True, lambda text: _body(text, lambda body: body.replace('+', '%20'))
                           .replace('urlencoded', 'urlencoded; charset=utf-8')),
    },
    'two': {
        'GET twice': (False, lambda text: text.replace('HEAD', 'GET')),
        'the first one closes': (False, lambda text: text.replace('\r\n\r\nGET', '\r\nConnection: close\r\n\r\nGET')),
        'the second one does not close': (False, lambda text: _line(text, 'Connection')),
        'no Host in the second one': (False, lambda text: _line(text.replace('\r\n\r\nGET', '\r\nA: b\r\n\r\nGET')
                                                                .replace('Host', 'host', 1), 'Host')),
        'one only': (False, lambda text: text.split('\r\n\r\n')[0] + '\r\n\r\n'),
        'three': (False, lambda text: text.replace('\r\n\r\nGET', '\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\nGET')),
        'keep-alive in full': (True, lambda text: text.replace('\r\n\r\nGET', '\r\nConnection: keep-alive\r\n\r\nGET')),
    },
}

# {file: {mistake: (the elements it loses, (right text, wrong text)...)}}
MISTAKES = {
    'sync.sh': {
        'errors go unnoticed': ({'sync_fails'}, ('set -euo pipefail  ', 'set -u  ')),
        'the status of a write is thrown away': (
            {'sync_fails'}, ('-o /dev/null "$url/$code"', '-o /dev/null "$url/$code" || true')),
        'everything is written again': (
            {'sync_updates', 'sync_again'}, (" | select($wanted[.] != $there[.])'", "'")),
        'nothing is deleted': ({'sync_deletes', 'sync_again'}, ('  curl -sSf -X DELETE "$url/$code"', '  :')),
        'the numbers become texts': (
            {'sync_creates', 'sync_updates', 'sync_deletes', 'sync_again', 'sync_fails'},
            ("'$wanted[$code]'", "'$wanted[$code] | map_values(tostring)'")),
        'the name of the file without quotes': (
            {'sync_creates', 'sync_updates', 'sync_deletes', 'sync_again', 'sync_fails'}, ('"$file")', '$file)')),
        'only what is missing is sent': (
            {'sync_updates', 'sync_again'}, ('select($wanted[.] != $there[.])', 'select($there[.] == null)')),
    },
    'members.py': {
        'the login is the session': (
            {'members_secret', 'members_logout'}, ('session = secrets.token_urlsafe(32)', 'session = login')),
        'the login in base64': (
            {'members_secret', 'members_logout'},
            ('session = secrets.token_urlsafe(32)',
             'import base64; session = base64.b64encode(f"{login}:member of the site".encode()).decode()')),
        'a counter': ({'members_secret'}, ('secrets.token_urlsafe(32)', 'f"session-of-this-site-{len(sessions):09}"')),
        'too short': ({'members_secret'}, ('secrets.token_urlsafe(32)', 'secrets.token_hex(3)')),
        'no HttpOnly': ({'members_cookie'}, ('; HttpOnly', '')),
        'no SameSite': ({'members_cookie'}, ('; SameSite=Lax', '')),
        'SameSite=None': ({'members_cookie'}, ('SameSite=Lax', 'SameSite=None')),
        'no Path': ({'members_cookie'}, ('; Path=/', '')),
        'no Max-Age': ({'members_cookie', 'members_logout'}, ('; Max-Age={life}', '')),
        'Secure on a site without TLS': (
            {'members_session', 'members_cookie', 'members_logout'}, ('; HttpOnly', '; HttpOnly; Secure')),
        'signed out in the browser only': (
            {'members_logout'}, ('    sessions.pop(request.cookies.get("QQcookieQQ"), None)\n', '')),
        'signed out on the server only': ({'members_logout'}, (', "Set-Cookie": cookie("", 0)', '')),
        'every session is closed': (
            {'members_logout'}, ('sessions.pop(request.cookies.get("QQcookieQQ"), None)', 'sessions.clear()')),
        'the page in answer to the form': (
            {'members_session'},
            ('Answer(303, {"Location": "/me", "Set-Cookie": cookie(session, LIFE)})',
             'Answer(200, {**HTML, "Set-Cookie": cookie(session, LIFE)}, PAGE.format(name=MEMBERS[login][1]))')),
        'a session for a wrong password': (
            {'members_session'}, (' or request.form.get("password") != MEMBERS[login][0]', '')),
    },
    'gate.py': {
        'a password with a colon': ({'gate_basic'}, ('login, _, password = base64', 'login, password = base64'),
                                    ('.decode().partition(":")', '.decode().split(":")')),
        'nonsense stops the program': ({'gate_basic'}, ('except ValueError: ', 'except KeyError: ')),
        '401 without the way to ask': ({'gate_basic'}, (', "WWW-Authenticate": \'Basic realm="QQrealmQQ"\'', '')),
        '403 for a wrong password': ({'gate_basic'}, ('return Answer(401, {**TEXT, "WWW-Authenticate": \'Basic',
                                                      'return Answer(403, {**TEXT, "WWW-Authenticate": \'Basic')),
        'tokens for ever': ({'gate_token'}, ('return login if time.time() < end else None', 'return login')),
        '401 for somebody without the right': (
            {'gate_token'}, ('Answer(403, TEXT', 'Answer(401, {**TEXT, "WWW-Authenticate": "Bearer"}')),
        '403 without a token': ({'gate_token'}, ('Answer(401, {**TEXT, "WWW-Authenticate": "Bearer"}',
                                                 'Answer(403, {**TEXT, "WWW-Authenticate": "Bearer"}')),
        'everybody may delete': ({'gate_token'}, ('login != ADMINISTRATOR', 'False')),
        'one token for all': ({'gate_token'}, ('token = secrets.token_urlsafe(32)', 'token = "a-token-" + "x" * 30')),
        'the life in the option is ignored': (
            {'gate_token'}, ('    lifetime = int(seconds)\n', '')),
    },
    'fresh.sh': {
        'downloaded each time': ({'fresh_same'}, ('--etag-compare "$file.etag" ', '')),
        'an error is not told': ({'fresh_changed'}, ('curl -sSf', 'curl -sS')),
        'the page of the error in the file': (
            {'fresh_changed'}, ('curl -sSf', 'curl -sS'), ('"$status" = 200', '"$status" != 304')),
        'the file is gone': ({'fresh_changed'}, ('  rm -f "$file.etag"', '  :')),
        'the version is not kept': ({'fresh_same'}, ('  mv "$file.etag.new" "$file.etag"\n', '')),
    },
    'cached.py': {
        'no quotes': ({'cached_etag', 'cached_304'}, ('''f'"{hashlib.sha256(data).hexdigest()[:20]}"\'''',
                                                      'hashlib.sha256(data).hexdigest()[:20]')),
        'the version is the size': (
            {'cached_etag', 'cached_304'}, ('hashlib.sha256(data).hexdigest()[:20]', 'len(data)')),
        'another version each time': (
            {'cached_etag', 'cached_304', 'cached_match'}, ('hashlib.sha256(data).hexdigest()[:20]',
                                                            'id(object())}{threading.get_ident()}{__import__("time")'
                                                            '.time_ns()')),
        'one version only is expected': (
            {'cached_304'}, ('''tag in re.findall(r'"[^"]*"', header or "")''', 'header == tag')),
        'the star': ({'cached_304'}, ('header == "*" or ', '')),
        '304 without the version': ({'cached_304'}, ('return Answer(304, headers)', 'return Answer(304)')),
        '304 is never sent': ({'cached_304'}, ('if names(request.headers', 'if False and names(request.headers')),
        'the page is never kept': ({'cached_page'}, ('"Cache-Control": "no-cache"}', '"Cache-Control": "no-store"}')),
        'the page is good for an hour': (
            {'cached_page'}, ('"Cache-Control": "no-cache"}', '"Cache-Control": "max-age=3600"}')),
        'nothing said of the page': ({'cached_page'}, (', "Cache-Control": "no-cache"}', '}')),
        'the page of one person for all': ({'cached_private'}, ('"private, no-cache"', '"no-cache"')),
        'the page of one person, for a minute': ({'cached_private'}, ('"private, no-cache"', '"max-age=60"')),
        'the script asked for each time': ({'cached_script'}, ('"public, max-age=31536000, immutable"', '"no-cache"')),
        'the script for one browser': ({'cached_script'}, ('"public, max-age', '"private, max-age')),
        'the last one wins': ({'cached_match'}, ('if wanted not in (tag, "*"):', 'if False:')),
        'without a version, it is accepted': ({'cached_match'}, ('if wanted is None:', 'if False:'),
                                              ('(tag, "*")', '(tag, "*", None)')),
        'refused, but written': (
            {'cached_match'},
            ('            if wanted not in (tag, "*"):\n',
             '            if wanted not in (tag, "*"):\n                open(path, "wb").write(request.body)\n')),
    },
    'cors.py': {
        'everybody': ({'cors_others', 'cors_cookies'},
                      ('    if origin in ALLOWED:\n        headers["Access-Control-Allow-Origin"] = origin\n',
                       '    headers["Access-Control-Allow-Origin"] = "*"\n    if origin in ALLOWED:\n')),
        'the origin is sent back': (
            {'cors_others', 'cors_cookies'},
            ('    if origin in ALLOWED:\n        headers["Access-Control-Allow-Origin"]',
             '    if origin:\n        headers["Access-Control-Allow-Origin"]')),
        'the beginning of the origin': (
            {'cors_others'},
            ('    if origin in ALLOWED:\n        headers["Access-Control-Allow-Origin"]',
             '    if origin and origin.startswith(ALLOWED):\n        headers["Access-Control-Allow-Origin"]')),
        'the name anywhere in the origin': (
            {'cors_others'},
            ('    if origin in ALLOWED:\n        headers["Access-Control-Allow-Origin"]',
             '    if origin and any(one.split("/")[2].split(":")[0] in origin for one in ALLOWED):\n'
             '        headers["Access-Control-Allow-Origin"]')),
        'one origin only': (
            {'cors_allowed', 'cors_others', 'cors_preflight', 'cors_vary', 'cors_exposed'},
            ('= origin\n', '= ALLOWED[0]\n')),
        'the errors are forgotten': (
            {'cors_allowed', 'cors_others', 'cors_vary'},
            ('    reply.headers += headers.items()\n',
             '    if reply.status == 200:\n        reply.headers += headers.items()\n')),
        'the question gets a 404': (
            {'cors_preflight', 'cors_cookies'}, ('if request.method == "OPTIONS": ', 'if False: ')),
        'DELETE as well': ({'cors_preflight'}, ('"GET, PUT"', '"GET, PUT, DELETE"')),
        'any method': ({'cors_preflight', 'cors_cookies'}, ('"GET, PUT"', '"*"')),
        'the header of the project': ({'cors_preflight'}, ('"Content-Type, QQtokenQQ"', '"Content-Type"')),
        'Content-Type': ({'cors_preflight', 'cors_cookies'}, ('"Content-Type, QQtokenQQ"', '"QQtokenQQ"')),
        'the question of anybody': (
            {'cors_others', 'cors_cookies', 'cors_preflight'},
            ('    if origin in ALLOWED:\n        headers["Access-Control-Allow-Origin"]',
             '    if origin:\n        headers["Access-Control-Allow-Origin"]'),
            ('        if origin in ALLOWED:\n            headers["Access-Control-Allow-Methods"]',
             '        if origin:\n            headers["Access-Control-Allow-Methods"]')),
        'without the cookies': (
            {'cors_cookies'}, ('        headers["Access-Control-Allow-Credentials"] = "true"\n', '')),
        'True with a capital letter': ({'cors_cookies'}, ('Credentials"] = "true"', 'Credentials"] = "True"')),
        'no Vary': ({'cors_vary'}, ('headers = {"Vary": "Origin"}  ', 'headers = {}  ')),
        'Vary for the allowed ones': (
            {'cors_vary'}, ('headers = {"Vary": "Origin"}  ', 'headers = {}  '),
            ('Allow-Origin"] = origin\n', 'Allow-Origin"] = origin\n        headers["Vary"] = "Origin"\n')),
        'the header is not exposed': (
            {'cors_exposed'}, ('        headers["Access-Control-Expose-Headers"] = "QQexposedQQ"\n', '')),
    },
    'harvest.py': {
        'a relative address': (
            {'harvest_pages', 'harvest_wait', 'harvest_again'}, ('return urljoin(url, address)', 'return address')),
        'Retry-After is not read': ({'harvest_wait'}, ('if error.code == 429:', 'if False:'),
                                    ('elif error.code < 500:', 'elif error.code < 500 and error.code != 429:')),
        'no time-out': ({'harvest_again'}, (', timeout=SILENCE', '')),
        'an answer that is cut': ({'harvest_again'}, ('except (OSError, http.client.HTTPException) as',
                                                      'except OSError as')),
        'one request more': ({'harvest_again'}, ('for number in range(TRIES):', 'for number in range(TRIES + 1):')),
        'always the same delay': ({'harvest_again'}, ('delay = DELAY * 2 ** number ', 'delay = DELAY ')),
        'at once': ({'harvest_again'}, ('delay = DELAY * 2 ** number ', 'delay = 0 ')),
        '404 is asked for again': ({'harvest_gone'}, ('elif error.code < 500:', 'elif False:')),
        'every failure has the status 1': (
            {'harvest_again', 'harvest_gone'}, ('return stop.args[0]', 'return 1')),
    },
    'order.py': {
        'no key': ({'order'}, (', "Idempotency-Key": key}', '}')),
        'a key per request': (
            {'order'},
            ('        try:\n', '        request.headers["Idempotency-key"] = str(uuid.uuid4())\n        try:\n')),
        'the key of the thing': ({'order'}, ('str(uuid.uuid4())', 'str(uuid.uuid5(uuid.NAMESPACE_URL, item))')),
        'one request': ({'order'}, ('range(TRIES)', 'range(1)')),
        'a wrong order again and again': ({'order'}, ('if error.code < 500:', 'if False:')),
    },
    'ws.py': {
        'the key without the GUID': ({'ws_handshake'}, ('(key + GUID)', 'key')),
        'in hexadecimal': ({'ws_handshake'}, ('base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()',
                                              'hashlib.sha1((key + GUID).encode()).hexdigest()')),
        'the mask': ({'ws_messages', 'ws_control'}, ('byte ^ mask[place % 4]', 'byte')),
        'a long text is received': ({'ws_messages'}, ('if size == 126:', 'if False:')),
        'a long text is sent': ({'ws_messages'}, ('if len(data) < 126 else', 'if len(data) < 256 else')),
        'the answer is masked': (
            {'ws_messages', 'ws_control'},
            ('connection.write(bytes([0x80 | kind]) + size + data)',
             'connection.write(bytes([0x80 | kind, size[0] | 0x80]) + size[1:] + bytes(4) + data)')),
        'pings are ignored': ({'ws_control'}, ('write_frame(connection, PONG, data)', 'pass')),
        'an empty pong': (
            {'ws_control'}, ('write_frame(connection, PONG, data)', 'write_frame(connection, PONG, b"")')),
        'no close frame': ({'ws_control'}, ('            write_frame(connection, CLOSE, data)\n', '')),
        'one text': ({'ws_messages', 'ws_control'}, ('.encode())\n        elif kind == PING',
                                       '.encode())\n            return\n        elif kind == PING')),
    },
    'ranges.py': {
        'the last byte is missing': ({'ranges_parts', 'ranges_changed'}, ('first:last + 1]', 'first:last]')),
        'the last bytes': ({'ranges_parts'}, ('size - min(size, int(last)), size\n', '0, last\n')),
        'beyond the end': ({'ranges_parts'}, ('min(int(last or size), size - 1)', 'int(last or size - 1)')),
        '200 for a part': ({'ranges_parts', 'ranges_changed'}, ('Answer(206', 'Answer(200')),
        'no Content-Range': (
            {'ranges_parts', 'ranges_changed'}, (', "Content-Range": f"bytes {first}-{last}/{size}"', '')),
        'after the end, an empty part': ({'ranges_refused'}, ('        raise IndexError(first)\n', '        pass\n')),
        '416 without the size': ({'ranges_refused'}, ('{"Content-Range": f"bytes */{size}"}', '{}')),
        'If-Range is ignored': ({'ranges_changed'}, ('not in (None, TAG):', 'not in (None, TAG) and False:')),
    },
    'events.py': {
        'a text of two lines': (
            {'events_live', 'events_back'},
            ('"".join(f"data: {line}\\n" for line in text.split("\\n"))', 'f"data: {text}\\n"')),
        'no empty line': ({'events_live', 'events_back'}, (' + "\\n"\n', '\n')),
        'not said to be events': ({'events_live', 'events_back'}, ('"text/event-stream"', '"text/plain"')),
        'no number': ({'events_back'}, ('f"id: {number}\\n" + ', '')),
        'everything again': ({'events_back'}, ('int(request.headers.get("Last-Event-ID") or 0)', '0')),
        'the last one again': ({'events_back'}, ('int(request.headers.get("Last-Event-ID") or 0)',
                                                 'max(0, int(request.headers.get("Last-Event-ID") or 0) - 1)')),
        'the stream ends': ({'events_live', 'events_back'},
                            ('            changed.wait_for(lambda: len(news) > last)\n',
                             '            if len(news) <= last:\n                return\n')),
    },
    'speak.py': {
        'the order of the header': ({'speak_languages'}, ('sorted(found, key=lambda wish: -wish[1])', 'found')),
        'q=0': ({'speak_languages', 'speak_encodings'}, ('float(quality or 1)', 'float(quality or 1) or 0.001')),
        'the countries': ({'speak_languages'}, ('if quality and name.partition("-")[0] in TEXTS:',
                                                'if quality and name in TEXTS:')),
        'capital letters': ({'speak_languages'}, ('name.strip().lower()', 'name.strip()')),
        'the language is not told': ({'speak_languages'}, (', "Content-Language": chosen', '')),
        'gzip for everybody': (            # a client that did not ask for it cannot read the text
            {'speak_encodings', 'speak_languages'},
            ('if any(name == "gzip" and quality for', 'if True or any(name for')),
        'compressed without a word': ({'speak_encodings'}, ('        headers["Content-Encoding"] = "gzip"\n', '')),
        'no Vary': ({'speak_vary'}, (',\n               "Vary": "Accept-Language, Accept-Encoding"}', '}')),
        'half of Vary': ({'speak_vary'}, ('"Accept-Language, Accept-Encoding"', '"Accept-Language"')),
    },
}

_START = "#!/usr/bin/env python3\n"
_END = '\n\nif __name__ == "__main__":\n    sys.exit(main(*sys.argv[1:]))\n'

# right programs written in another way: {file: {label: text}}
OTHERS = {
    'sync.sh': {'temporary files, a loop that reads': r'''#!/bin/bash
work=$(mktemp -d) || exit 1
trap 'rm -rf "$work"' EXIT
curl -sS --fail "$2" -o "$work/there" || { echo "cannot read $2" >&2; exit 2; }
jq -c 'sort_by(.code)[]' "$1" > "$work/wanted" || exit 2
problem=0
while IFS= read -r object; do
  code=$(jq -r .code <<< "$object")
  if ! jq -e --argjson o "$object" 'any(.[]; . == $o)' "$work/there" > /dev/null; then
    status=$(printf %s "$object" | curl -sS -o "$work/answer" -w '%{http_code}' -X PUT --data-binary @- \
             -H 'Content-Type: application/json' "$2/$code")
    case $status in 2??) ;; *) cat "$work/answer" >&2; problem=1 ;; esac
  fi
done < "$work/wanted"
jq -r '.[].code' "$work/there" | while IFS= read -r code; do
  jq -e --arg c "$code" 'any(.[]; .code == $c)' "$1" > /dev/null || curl -sSf -X DELETE "$2/$code" || exit 3
done || problem=1
exit $problem
'''},
    'fresh.sh': {'If-None-Match by hand': r'''#!/bin/bash
tag=
[ -f "$2" ] && [ -f "$2.etag" ] && tag=$(cat "$2.etag")
code=$(curl -sS -D "$2.head" -o "$2.part" -w '%{http_code}' ${tag:+-H "If-None-Match: $tag"} "$1") || exit 5
case $code in
304) rm -f "$2.part" ;;
200) mv "$2.part" "$2" && sed -n 's/^etag: *//Ip' "$2.head" | tr -d '\r' > "$2.etag" ;;
*) echo "status $code" >&2; rm -f "$2.part"; exit 6 ;;
esac
'''},
    'members.py': {'http.cookies, a list of headers, uuid4': _START + '''import sys, uuid
from http.cookies import SimpleCookie
from web import Answer, run
MEMBERS = QQmembersQQ
open_ones = {}
def cookie(value, life):
    made = SimpleCookie({"QQcookieQQ": value})
    for key, one in (("path", "/"), ("max-age", life), ("httponly", True), ("samesite", "Strict")):
        made["QQcookieQQ"][key] = one
    return ("set-cookie", made["QQcookieQQ"].OutputString())
def answer(request):
    now = SimpleCookie(request.headers.get("cookie") or "").get("QQcookieQQ")
    login = open_ones.get(now.value if now else None)
    if request.path == "/login" and request.method == "POST":
        name = request.form.get("login", "")
        if MEMBERS.get(name, ("", ""))[0] and MEMBERS[name][0] == request.form.get("password"):
            key = str(uuid.uuid4())
            open_ones[key] = name
            return Answer(303, [("location", f"http://{request.headers.get('Host')}/me"), cookie(key, QQlifeQQ)])
        return Answer(401, [("WWW-Authenticate", "Form")], "no")
    if request.path == "/logout" and request.method == "POST":
        if now:
            open_ones.pop(now.value, None)
        return Answer(303, [cookie("", 0), ("Location", "/login")])
    if request.path == "/me" and login:
        return Answer(200, {"Content-Type": "text/html"}, MEMBERS[login][1].encode())
    return Answer(303, {"Location": "/login"})
def main(port):
    run(port, answer)
''' + _END},
    'gate.py': {'an exception, a clock that never goes back': _START + '''import binascii, json, secrets, sys, time
from web import Answer, run
PASSWORDS = QQpasswordsQQ
life, tokens, items = QQgate_lifeQQ, {}, QQgoodsQQ
class No(Exception): pass
def basic(request):
    words = (request.headers.get("authorization") or "").split()
    if len(words) == 2 and words[0].upper() == "BASIC":
        try:
            pair = binascii.a2b_base64(words[1])
        except binascii.Error:
            raise No
        for login, password in PASSWORDS.items():
            if secrets.compare_digest(pair, f"{login}:{password}".encode()):
                return login
    raise No
def reply(request):
    route = request.method, request.path
    if route == ("GET", "/report"):
        basic(request)
        return Answer(200, {"Content-Type": "text/plain"}, "QQreportQQ")
    if route == ("POST", "/token"):
        login, token = basic(request), secrets.token_hex(16)
        tokens[token] = login, time.monotonic() + life
        return Answer(200, {"Content-Type": "application/json"},
                      json.dumps(dict(token_type="bearer", access_token=token, expires_in=life)))
    words = (request.headers.get("Authorization") or "x").split()
    login, end = tokens.get(words[-1], ("", 0))
    if words[0] != "Bearer" or time.monotonic() >= end:
        return Answer(401, {"www-authenticate": 'Bearer error="invalid_token"'})
    if request.method == "DELETE":
        return Answer(200, {}, "[]") if login == "QQadministratorQQ" else Answer(403)
    return Answer(200, {"Content-Type": "application/json"}, json.dumps(items))
def answer(request):
    try:
        return reply(request)
    except No:
        return Answer(401, {"WWW-Authenticate": 'Basic realm="QQrealmQQ", charset="UTF-8"'})
def main(port, seconds=None):
    global life
    life = int(seconds or life)
    run(port, answer)
''' + _END},
    'cached.py': {'the time of the file, weak versions, max-age=0': _START + '''import os, sys, threading, zlib
from web import Answer, run
def tag(path):
    with open(path, "rb") as file:
        return f'W/"{os.stat(path).st_mtime_ns:x}-{zlib.crc32(file.read()):x}"'
def answer(request):
    path = sys.argv[2]
    if request.path == "/me":
        return Answer(200, {"Cache-Control": "no-store"}, "me")
    if request.path == "QQscriptQQ":
        return Answer(200, {"Cache-Control": "max-age=31536000", "Content-Type": "text/javascript"}, "1")
    now = tag(path)
    if request.method == "PUT":
        if "If-Match" not in request.headers:
            return Answer(428)
        if request.headers["If-Match"].strip() != now:
            return Answer(412)
        with open(path, "wb") as file:
            file.write(request.body)
        return Answer(200, {"ETag": tag(path)}, "written")
    said = (request.headers.get("If-None-Match") or "").strip()
    known = [one.strip().removeprefix("W/") for one in said.split(",")]
    headers = {"ETag": now, "Cache-Control": "public, max-age=0, must-revalidate", "Content-Type": "text/html"}
    if said == "*" or now.removeprefix("W/") in known:
        return Answer(304, headers)
    with open(path, "rb") as file:
        return Answer(200, headers, file.read())
def main(port, path):
    run(port, answer)
''' + _END},
    'cors.py': {'the answer first, more than what is asked': _START + '''import json, sys
from web import Answer, run
OK = {"QQallowed_firstQQ", "QQallowed_secondQQ"}
stock = QQstockQQ
def do(request):
    parts = request.path.strip("/").split("/")
    if request.path == "/me":
        return 200, {"visitor": request.cookies.get("visitor")}
    if parts == ["stock"]:
        return 200, stock
    if len(parts) == 2 and parts[1] in stock:
        if request.method == "PUT":
            stock[parts[1]] = json.loads(request.body)["left"]
        return 200, {"left": stock[parts[1]]}
    return 404, {"error": "?"}
def answer(request):
    origin = request.headers.get("Origin")
    more = [("vary", "accept-encoding"), ("vary", "origin"), ("Access-Control-Expose-Headers", "etag, qqexposed")]
    more = [(name, value.replace("qqexposed", "QQexposedQQ".lower())) for name, value in more]
    if origin in OK:
        more += [("access-control-allow-origin", origin), ("access-control-allow-credentials", "true")]
    if request.method == "OPTIONS":
        return Answer(200, more + [("Access-Control-Allow-Methods", "PUT,GET,HEAD,OPTIONS"),
                                   ("Access-Control-Allow-Headers", "qqtoken , content-type".replace(
                                    "qqtoken", "QQtokenQQ".lower()))], "")
    status, found = do(request)
    return Answer(status, more + [("QQexposedQQ", str(sum(stock.values())))], json.dumps(found))
def main(port):
    run(port, answer)
''' + _END},
    'harvest.py': {'http.client, a little chance in the delays': _START + '''import http.client, json, random, sys, time
from urllib.parse import urljoin, urlsplit
def one(url):
    place = urlsplit(url)
    connection = http.client.HTTPConnection(place.hostname, place.port, timeout=2)
    try:
        connection.request("GET", place.path + (f"?{place.query}" if place.query else ""))
        reply = connection.getresponse()
        return reply.status, reply.headers, reply.read()
    finally:
        connection.close()
def main(url):
    while url:
        count, wait = 0, QQdelayQQ
        while True:
            count += 1
            try:
                status, headers, body = one(url)
            except Exception as error:
                status, headers = 599, {}
            if status == 200:
                break
            if 400 <= status < 500 and status != 429:
                print("refused", status, file=sys.stderr)
                return 4
            if count == QQtriesQQ:
                print("too many failures", file=sys.stderr)
                return 3
            time.sleep(int(headers["Retry-After"]) if status == 429 else wait * random.uniform(1, 1.2))
            wait *= 2
        for record in json.loads(body)["items"]:
            print(record["name"])
        links = [part.split(";") for part in (headers["Link"] or "").split(",") if "next" in part]
        url = urljoin(url, links[0][0].strip(" <>")) if links else None
    return 0
''' + _END},
    'order.py': {'http.client, the key in hexadecimal': _START + '''import http.client, json, secrets, sys, time
from urllib.parse import urlsplit
def main(url, item):
    place, key = urlsplit(url), secrets.token_hex(16)
    for wait in [QQdelayQQ * 2 ** n for n in range(QQtriesQQ)]:
        connection = http.client.HTTPConnection(place.netloc, timeout=2)
        try:
            connection.request("POST", place.path, json.dumps({"item": item}),
                               {"content-type": "application/json", "idempotency-key": key})
            reply = connection.getresponse()
            body = reply.read()
            if reply.status == 201:
                print(json.loads(body)["number"])
                return 0
            if reply.status < 500:
                return 4
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(wait)
    return 3
''' + _END},
    'ws.py': {'one function, long frames': _START + '''import base64, hashlib, struct, sys
from web import Answer, run
def talk(c):
    while head := c.read(2):
        kind, n = head[0] & 15, head[1] & 127
        n = struct.unpack("!H", c.read(2))[0] if n == 126 else struct.unpack("!Q", c.read(8))[0] if n == 127 else n
        mask = int.from_bytes(c.read(4) * (n // 4 + 1), "big")
        size = (n // 4 + 1) * 4
        data = (int.from_bytes(c.read(n).ljust(size, b"\\0"), "big") ^ mask).to_bytes(size, "big")[:n]
        if kind == 1:
            data = ("QQws_wordQQ " + "".join(reversed(data.decode()))).encode()
        kind = {9: 10}.get(kind, kind)
        c.write(struct.pack("!BB", 128 + kind, len(data)) if len(data) < 126 else
                struct.pack("!BBH", 128 + kind, 126, len(data)))
        c.write(data)
        if kind == 8:
            break
def answer(request):
    if "Sec-WebSocket-Key" not in request.headers:
        return Answer(426, {"Upgrade": "websocket"})
    key = request.headers["Sec-WebSocket-Key"].encode() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    return Answer(101, [("upgrade", "WebSocket"), ("connection", "upgrade"),
                        ("sec-websocket-accept", base64.b64encode(hashlib.sha1(key).digest()).decode())], talk)
def main(port):
    run(port, answer)
''' + _END},
    'ranges.py': {'one function': _START + '''import sys
from web import Answer, run
DATA = b"".join(b"line %04d\\n" % n for n in range(200))
def answer(request):
    head, n = {"accept-ranges": "bytes", "etag": '"QQrange_tagQQ"'}, len(DATA)
    asked, only = request.headers.get("Range"), request.headers.get("If-Range")
    if not asked or not asked.startswith("bytes=") or only and only != head["etag"]:
        return Answer(200, head, DATA)
    a, b = asked[6:].split("-")
    a, b = (int(a), int(b) if b else n - 1) if a else (n - int(b), n - 1)
    if a >= n:
        return Answer(416, {"content-range": "bytes */%d" % n}, "after the end")
    part = DATA[a:b + 1]
    return Answer(206, {**head, "content-range": "bytes %d-%d/%d" % (a, a + len(part) - 1, n)}, part)
def main(port):
    run(port, answer)
''' + _END},
    'events.py': {'a queue per page, a comment, CR LF': _START + '''import queue, sys, threading
from web import Answer, run
news, pages, lock = [], [], threading.Lock()
def text(number):
    return "".join(f"data:{line}\\r\\n" for line in news[number - 1].split("\\n")) + f"id:{number}\\r\\n\\r\\n"
def stream(last):
    mine = queue.Queue()
    with lock:
        pages.append(mine)
        old = list(range(last + 1, len(news) + 1))
    yield ": welcome\\n\\n"
    for number in old:
        yield text(number)
    while True:
        yield text(mine.get())
def answer(request):
    if request.method == "POST":
        with lock:
            news.append(request.body.decode())
            for page in pages:
                page.put(len(news))
        return Answer(200, {}, "ok")
    return Answer(200, {"Content-Type": "text/event-stream; charset=utf-8"},
                  stream(int(request.headers.get("Last-Event-ID", 0))))
def main(port):
    run(port, answer)
''' + _END},
    'speak.py': {'regular expressions, two headers Vary': _START + '''import gzip, re, sys
from web import Answer, run
TEXTS = QQtextsQQ
def parse(header):
    found = {}
    for name, _, q in re.findall(r"([a-zA-Z*-]+)\\s*(;\\s*q=([0-9.]+))?", header or ""):
        found.setdefault(name.lower().split("-")[0], float(q) if q else 1.0)
    return found
def answer(request):
    wish = {name: q for name, q in parse(request.headers.get("Accept-Language")).items() if name in TEXTS and q}
    name = max(wish, key=wish.get) if wish else list(TEXTS)[0]
    headers = [("Content-Language", name), ("Vary", "accept-language"), ("Vary", "accept-encoding"),
               ("Content-Type", "text/plain; charset=utf-8")]
    data = TEXTS[name].encode()
    if parse(request.headers.get("Accept-Encoding")).get("gzip"):
        return Answer(200, headers + [("Content-Encoding", "gzip")], gzip.compress(data))
    return Answer(200, headers, data)
def main(port):
    run(port, answer)
''' + _END},
}


def _changed(text, *changes):
    for right, wrong in changes:
        assert text.count(right) == 1, (text.count(right), right)
        text = text.replace(right, wrong)
    return text


def cases(lab):
    """``[(file, label, text, the elements lost)]``: every mistake, then every other way."""
    made = [(name, label, _changed(lab.SOLUTIONS[name], *changes), lost)
            for name, found in MISTAKES.items() for label, (lost, *changes) in found.items()]
    made += [(name, label, text, set()) for name, found in OTHERS.items() for label, text in found.items()]
    made += [(name, fault, lab.broken(name, fault), {f'repair_{name}'})
             for name in REPAIRS for fault in lab.FAULTS[name]]
    return made


def rounds(lab):
    """The cases put together, one per file in each round: a file decides its own elements alone, so that a round tells
    as much as an evaluation per case.  ``[{file: (label, text, lost)}]``."""
    queues = {}
    for name, label, text, lost in cases(lab):
        queues.setdefault(name, []).append((label, text, lost))
    return [{name: queue[k] for name, queue in queues.items() if k < len(queue)}
            for k in range(max(map(len, queues.values())))]


def checks_of(files, known):
    """The checks of the tool that run these files; *known*: the names of all of them."""
    starts = tuple(name.partition('.')[0] for name in files)
    return {check for check in known if check.startswith(starts)}


def write_files(lab, plan, directory, changed=None):
    """The right files of the lab in *directory*, as the evaluation puts them there, but those of *changed*
    (``{file: text}``)."""
    changed, directory = changed or {}, Path(directory)
    for sub in ('repair', 'raw'):
        (directory / sub).mkdir(parents=True, exist_ok=True)
    (directory / 'web.py').write_text(webprog.source('webprog_server.py'))
    for name in lab.SOLUTIONS:
        (directory / name).write_text(lab.fill(plan, changed.get(name, lab.SOLUTIONS[name])))
    for name in REPAIRS:
        (directory / 'repair' / f'{name}.py').write_text(changed.get(name, lab.REPAIRED[name]))
    for name, text in lab.requests(plan).items():
        (directory / 'raw' / name).write_bytes(changed.get(name, text).encode())
