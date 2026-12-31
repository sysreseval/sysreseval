"""The session cookie of the portal: the identity of the browser, signed with the portal secret
(HMAC-SHA256, stdlib), ``HttpOnly``, ``SameSite=Strict``, ``Secure`` behind HTTPS.  Nothing is
stored server-side.  A cookie lives ``MAX_AGE`` seconds from the sign-in (its ``iat``): a re-issue
(the language change of ``/api/language``) keeps that date, so that a session never slides, and
the role, group and administrator flag it carries are those of the sign-in until then."""
import base64
import hmac
import hashlib
import json
import time

from ..identity import Identity, IdentityError, request_key

COOKIE_NAME = 'sreweb_session'
#: The issue time of the session cookie of the request (``request[SESSION_IAT_KEY]``, set by the
#: identity middleware with the identity): what a re-issue keeps.
SESSION_IAT_KEY = request_key('session_iat')
CSRF_HEADER = 'X-Requested-With'
CSRF_VALUE = 'sre-web'
MAX_AGE = 14 * 24 * 3600
LANG_COOKIE = 'sreweb_lang'          # the language outside the session (proxy mode has no session cookie)
LANG_MAX_AGE = 365 * 24 * 3600
#: The theme of the pages, a display preference of the browser like the language: no identity
#: is asked for it (the sign-in page offers the choice too).  ``system`` = the colour scheme the
#: browser prefers.  The default is the look of before the themes.
THEME_COOKIE = 'sreweb_theme'
THEME_LIGHT = 'light'
THEME_DARK = 'dark'
THEME_SYSTEM = 'system'
THEMES = (THEME_LIGHT, THEME_DARK, THEME_SYSTEM)
DEFAULT_THEME = THEME_LIGHT
#: The ``media`` of the ``<link>`` of the dark sheet (``sre-dark.css``: the dark value of every
#: colour variable of ``sre.css``, nothing else) for each theme: the page is drawn in its theme
#: from the first paint, without a script.
THEME_MEDIA = {THEME_LIGHT: 'not all', THEME_DARK: 'all', THEME_SYSTEM: '(prefers-color-scheme: dark)'}


def _sign(secret: str, payload: bytes) -> str:
    return hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest()


def same_secret(given: str, expected: str) -> bool:
    """Whether *given* (what a request brought: the signature of a cookie, a bearer token) is
    *expected*, compared in constant time.  As bytes: ``hmac.compare_digest`` refuses two strings
    when one holds a character that is not ASCII, and a header that is no UTF-8 reaches the portal
    as lone surrogates, which a plain ``encode`` refuses too (``surrogatepass`` encodes every
    string, and two strings give the same bytes only when they are equal)."""
    return hmac.compare_digest(given.encode('utf-8', 'surrogatepass'), expected.encode('utf-8', 'surrogatepass'))


def encode(identity: Identity, secret: str, now: float | None = None) -> str:
    payload = dict(identity.to_dict(), iat=int(now if now is not None else time.time()))
    raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    body = base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')
    return f"{body}.{_sign(secret, raw)}"


def decode_iat(value: str, secret: str, now: float | None = None,
               max_age: float = MAX_AGE) -> tuple[Identity | None, int | None]:
    """The identity of a cookie value and the time it was issued (its ``iat``, what a re-issue
    keeps); ``(None, None)`` when missing, forged or expired."""
    if not value or '.' not in value:
        return None, None
    body, _, signature = value.rpartition('.')
    try:
        raw = base64.urlsafe_b64decode(body + '=' * (-len(body) % 4))
    except (ValueError, TypeError):
        return None, None
    if not same_secret(signature, _sign(secret, raw)):
        return None, None
    try:
        payload = json.loads(raw)
    except ValueError:
        return None, None
    if not isinstance(payload, dict):
        return None, None
    iat = payload.pop('iat', 0)
    current = now if now is not None else time.time()
    if not isinstance(iat, (int, float)) or current - iat > max_age or iat > current + 300:
        return None, None
    try:
        identity = Identity(**{k: payload[k] for k in ('login', 'fullname', 'email', 'role', 'language', 'anonymous',
                                                       'group', 'administrator') if k in payload})
    except (IdentityError, TypeError):
        return None, None
    return identity, int(iat)


def decode(value: str, secret: str, now: float | None = None, max_age: float = MAX_AGE) -> Identity | None:
    """The identity of a cookie value, ``None`` when missing, forged or expired."""
    return decode_iat(value, secret, now, max_age)[0]


def set_cookie(response, identity: Identity, secret: str, *, secure: bool, issued_at: float | None = None,
               now: float | None = None, path: str = '/'):
    """A new session cookie (a sign-in), or, with *issued_at*, the cookie of the session issued
    then signed again with *identity* (a language change): it keeps its issue date and the time
    it has left, so that a session never lives past ``MAX_AGE`` from the sign-in.  *path*: the
    ``Path`` of the cookie (``WebConfig.cookie_path``: the sub-path of the site when it has one)."""
    current = now if now is not None else time.time()
    if issued_at is None:
        issued_at, max_age = current, MAX_AGE
    else:
        max_age = max(1, int(issued_at + MAX_AGE - current))
    response.set_cookie(COOKIE_NAME, encode(identity, secret, now=issued_at), max_age=max_age, httponly=True,
                        secure=secure, samesite='Strict', path=path)


def clear_cookie(response, *, path: str = '/'):
    response.del_cookie(COOKIE_NAME, path=path)


def choose_language(candidates, languages) -> str:
    """The first of *candidates* (``?lang=``, the language cookie...) among *languages*, else
    the first language."""
    for candidate in candidates:
        if candidate and candidate in languages:
            return candidate
    return languages[0]


def set_language_cookie(response, language: str, *, secure: bool, path: str = '/'):
    response.set_cookie(LANG_COOKIE, language, max_age=LANG_MAX_AGE, httponly=True, secure=secure,
                        samesite='Lax', path=path)


def choose_theme(value) -> str:
    """*value* (the theme cookie) when it names a theme, else the default one."""
    return value if value in THEMES else DEFAULT_THEME


def set_theme_cookie(response, theme: str, *, secure: bool, path: str = '/'):
    response.set_cookie(THEME_COOKIE, theme, max_age=LANG_MAX_AGE, httponly=True, secure=secure,
                        samesite='Lax', path=path)
