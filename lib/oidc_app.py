#!/usr/bin/env python3
"""A small company application whose users sign in at an OpenID Connect provider.

Usage: app.py CONFIGURATION-FILE

Pages: ``/`` (open to everybody), ``/login`` (starts a sign-in), ``/callback`` (the provider sends the browser
back here), ``/me`` (who is signed in, JSON; only the allowed group), ``/logout`` (closes the session of this
application), and ``/api/me`` (the same answer for a program that sends an ID token of the provider:
``Authorization: Bearer TOKEN``).

The configuration (INI):

    [application]
    name = expenses
    address = https://expenses.example.com:8441     the address of the application, as browsers see it
    port = 8441
    certificate = /etc/lab-apps/tls/site.crt
    key = /etc/lab-apps/tls/site.key

    [provider]
    issuer = https://sso.example.com/
    client_id = expenses
    client_secret = ...
    redirect_uri = https://expenses.example.com:8441/callback
    scope = openid profile email groups

    [token]
    issuer = https://sso.example.com/     the issuer the ID token must name
    audience = expenses                   the client the ID token must be made for
    keys = provider                       "provider": the keys it publishes; or a file that holds a key set
    key_id =                              accept this key only (empty: the key the token names)
    keys_refresh = hourly                 "hourly", or "never": the keys in the cache file are used for ever
    keys_cache = /var/cache/lab-apps/expenses.json
    check_issuer = yes
    check_audience = yes
    check_signature = yes
    check_state = yes

    [access]
    groups_claim = groups                 the claim that lists the groups of the user
    allowed_group = finance               "*": everybody

The user reads a short message; the reason of a failure is written on the error output (the journal of the
service).  Standard library and python3-jwcrypto.
"""
import base64
import configparser
import html
import http.cookies
import json
import secrets
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LEEWAY = 60             # seconds of difference accepted between two clocks
REFRESH = 3600
COOKIE = "lab_session"
STATE_COOKIE = "lab_signin"


class SignInError(Exception):
    """A sign-in that fails: *str(error)* goes to the journal, never to the user."""


def log(message: str):
    print(message, file=sys.stderr, flush=True)


def fetch(url: str, form: dict = None, headers: dict = None) -> dict:
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers or {}), timeout=8) as reply:
            return json.loads(reply.read())
    except urllib.error.HTTPError as error:
        raise SignInError(f"{url} answered {error.code}: {error.read(300).decode(errors='replace').strip()}")
    except (OSError, ValueError) as error:
        raise SignInError(f"{url}: {error}")


class Application:
    def __init__(self, config: configparser.ConfigParser):
        self.config = config
        self.name = config["application"]["name"]
        self.address = config["application"]["address"].rstrip("/")
        self.sessions = {}
        self.lock = threading.Lock()
        self._discovery = (0.0, None)

    # -- the provider ----------------------------------------------------------------------------

    def discovery(self) -> dict:
        read_at, document = self._discovery
        if document is None or time.time() - read_at > 30:
            issuer = self.config["provider"]["issuer"]
            document = fetch(issuer.rstrip("/") + "/.well-known/openid-configuration")
            self._discovery = (time.time(), document)
        return document

    def key_set(self) -> str:
        token = self.config["token"]
        source = token.get("keys", "provider")
        if source != "provider":
            return Path(source).read_text()
        cache = Path(token.get("keys_cache", f"/var/cache/lab-apps/{self.name}.json"))
        never = token.get("keys_refresh", "hourly") == "never"
        if cache.exists() and (never or time.time() - cache.stat().st_mtime < REFRESH) and self._made_here(cache, never):
            return cache.read_text()
        keys = json.dumps(fetch(self.discovery()["jwks_uri"]))
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(keys)
        self._cached = True
        return keys

    _cached = False

    def _made_here(self, cache: Path, never: bool) -> bool:
        """An hourly cache is used once this process wrote it; a cache kept for ever, whoever wrote it."""
        return never or self._cached

    def login_url(self, state: str, nonce: str) -> str:
        provider = self.config["provider"]
        return self.discovery()["authorization_endpoint"] + "?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": provider["client_id"], "redirect_uri": provider["redirect_uri"],
            "scope": provider["scope"], "state": state, "nonce": nonce})

    def sign_in(self, code: str, nonce: str) -> dict:
        """The user a code stands for."""
        provider = self.config["provider"]
        basic = base64.b64encode(f"{provider['client_id']}:{provider['client_secret']}".encode()).decode()
        reply = fetch(self.discovery()["token_endpoint"],
                      form={"grant_type": "authorization_code", "code": code, "redirect_uri": provider["redirect_uri"]},
                      headers={"Authorization": f"Basic {basic}"})
        claims = self.checked(reply.get("id_token", ""))
        if claims.get("nonce") != nonce:
            raise SignInError("ID token refused: its nonce is not the one of this sign-in")
        more = fetch(self.discovery()["userinfo_endpoint"],
                     headers={"Authorization": f"Bearer {reply.get('access_token', '')}"})
        if more.get("sub") != claims.get("sub"):
            raise SignInError("the user information is about somebody else than the ID token")
        return self.user({**claims, **more})

    # -- the token -------------------------------------------------------------------------------

    def checked(self, text: str) -> dict:
        """The claims of an ID token, once the checks of the configuration are done."""
        from jwcrypto import jwk, jws
        from jwcrypto.common import JWException
        rules = self.config["token"]
        token = jws.JWS()
        try:
            token.deserialize(text)
            header = token.jose_header
            payload = token.objects["payload"]
        except (JWException, ValueError, KeyError) as error:
            raise SignInError(f"not a token: {error}")
        if rules.getboolean("check_signature", True):
            if header.get("alg") != "RS256":
                raise SignInError(f"ID token refused: algorithm {header.get('alg')!r}")
            kid = rules.get("key_id", "") or header.get("kid")
            if rules.get("key_id", "") and header.get("kid") != kid:
                raise SignInError(f"ID token refused: signed with the key {header.get('kid')!r}, only {kid!r} is accepted")
            key = jwk.JWKSet.from_json(self.key_set()).get_key(kid)
            if key is None:
                raise SignInError(f"ID token refused: signed with the key {kid!r}, which is not in the key set")
            try:
                token.verify(key, alg="RS256")
            except JWException:
                raise SignInError("ID token refused: wrong signature")
        claims = json.loads(payload)
        audience = claims.get("aud")
        audience = audience if isinstance(audience, list) else [audience]
        if rules.getboolean("check_issuer", True) and claims.get("iss") != rules["issuer"]:
            raise SignInError(f"ID token refused: its issuer is {claims.get('iss')!r}, {rules['issuer']!r} is expected")
        if rules.getboolean("check_audience", True) and rules["audience"] not in audience:
            raise SignInError(f"ID token refused: made for {audience!r}, {rules['audience']!r} is expected")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < time.time() - LEEWAY:
            raise SignInError("ID token refused: expired")
        return claims

    def user(self, claims: dict) -> dict:
        access = self.config["access"]
        groups = claims.get(access["groups_claim"], [])
        groups = [groups] if isinstance(groups, str) else list(groups)
        allowed = access["allowed_group"] in ("*", *groups)
        if not allowed:
            log(f"{claims.get('sub')}: access refused, claim {access['groups_claim']!r} = {groups!r}, "
                f"{access['allowed_group']!r} is required")
        return {"login": claims.get("sub"), "name": claims.get("name"), "email": claims.get("email"),
                "groups": groups, "allowed": allowed}


PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{name}</title>
<style>body{{font-family:sans-serif;max-width:42em;margin:3em auto}}</style></head>
<body><h1>{name}</h1>{body}</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    app: Application = None
    protocol_version = "HTTP/1.1"

    def log_message(self, template, *args):
        pass

    def reply(self, status: int, body: str, kind: str = "text/html", headers=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def page(self, status: int, body: str, headers=()):
        self.reply(status, PAGE.format(name=html.escape(self.app.name), body=body), headers=headers)

    def json(self, status: int, document: dict):
        self.reply(status, json.dumps(document) + "\n", "application/json")

    def cookie(self, name: str) -> str:
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return ""
        return jar[name].value if name in jar else ""

    def do_GET(self):
        path, _, query = self.path.partition("?")
        handler = {"/": self.home, "/login": self.login, "/callback": self.callback, "/me": self.me,
                   "/logout": self.logout, "/api/me": self.api_me}.get(path)
        if handler is None:
            return self.page(404, "<p>No such page.</p>")
        try:
            handler(dict(urllib.parse.parse_qsl(query)))
        except SignInError as error:
            log(f"sign-in failed: {error}")
            self.page(502, "<p>The sign-in failed. Please tell the administrators of this application.</p>")
        except Exception as error:                      # a wrong setting: told in the journal, the service goes on
            log(f"error on {path}: {type(error).__name__}: {error}")
            self.page(500, "<p>Internal error. Please tell the administrators of this application.</p>")

    def session(self) -> dict:
        return self.app.sessions.get(self.cookie(COOKIE), {}).get("user") or {}

    def home(self, query):
        user = self.session()
        if not user:
            return self.page(200, "<p>Welcome.</p><p><a href='/login'>Sign in</a></p>")
        who = html.escape(f"{user['name'] or '-'} ({user['login']}), {user['email'] or 'no address'}")
        groups = html.escape(", ".join(user["groups"]) or "none")
        access = "You may work here." if user["allowed"] else "Your account may not use this application."
        self.page(200, f"<p>Signed in: {who}</p><p>Groups: {groups}</p><p>{access}</p>"
                       "<p><a href='/logout'>Sign out of this application</a></p>")

    def login(self, query):
        state, nonce, key = secrets.token_urlsafe(16), secrets.token_urlsafe(16), secrets.token_urlsafe(24)
        url = self.app.login_url(state, nonce)
        with self.app.lock:
            self.app.sessions[key] = {"state": state, "nonce": nonce}
        self.reply(302, "", headers=[("Location", url),
                                     ("Set-Cookie", f"{STATE_COOKIE}={key}; Path=/; Secure; HttpOnly; SameSite=Lax")])

    def callback(self, query):
        if "error" in query:
            raise SignInError(f"the provider answered {query['error']}: {query.get('error_description', '')}")
        with self.app.lock:
            started = self.app.sessions.pop(self.cookie(STATE_COOKIE), None)
        if self.app.config["token"].getboolean("check_state", True):
            if not started or started.get("state") != query.get("state"):
                raise SignInError("this sign-in was not started by this browser (state)")
        nonce = (started or {}).get("nonce")
        if started is None:                             # check_state = no: anybody's code is taken
            nonce = self.nonce_of(query)
        user = self.app.sign_in(query.get("code", ""), nonce)
        key = secrets.token_urlsafe(24)
        with self.app.lock:
            self.app.sessions[key] = {"user": user}
        self.reply(302, "", headers=[("Location", self.app.address + "/"),
                                     ("Set-Cookie", f"{COOKIE}={key}; Path=/; Secure; HttpOnly; SameSite=Lax")])

    def nonce_of(self, query) -> str:
        """Without the state of the browser, the pending sign-in that this ``state`` belongs to."""
        with self.app.lock:
            for key, session in list(self.app.sessions.items()):
                if session.get("state") == query.get("state"):
                    return self.app.sessions.pop(key)["nonce"]
        return ""

    def me(self, query):
        user = self.session()
        if not user:
            return self.json(401, {"error": "not signed in"})
        self.json(200 if user["allowed"] else 403, user if user["allowed"] else {"error": "not allowed"})

    def api_me(self, query):
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        try:
            user = self.app.user(self.app.checked(token if scheme.lower() == "bearer" else ""))
        except SignInError as error:
            log(f"/api/me: {error}")
            return self.json(401, {"error": "invalid token"})
        self.json(200 if user["allowed"] else 403, user if user["allowed"] else {"error": "not allowed"})

    def logout(self, query):
        with self.app.lock:
            self.app.sessions.pop(self.cookie(COOKIE), None)
        self.page(200, "<p>Signed out of this application.</p>",
                  headers=[("Set-Cookie", f"{COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly")])


def main(path: str) -> int:
    config = configparser.ConfigParser(interpolation=None)
    if not config.read(path):
        log(f"cannot read {path}")
        return 1
    Handler.app = Application(config)
    settings = config["application"]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(settings["certificate"], settings["key"])

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(30)
            return context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False), address

        def handle_error(self, request, client_address):
            pass                                        # a browser that hangs up

    server = Server(("", settings.getint("port")), Handler)
    log(f"{Handler.app.name}: {Handler.app.address}, provider {config['provider']['issuer']}")
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]) if len(sys.argv) == 2 else 2)
