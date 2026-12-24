#!/usr/bin/env python3
"""The demo application of the OpenBao lab (``lab/sre/_DRAFT_misc/openbao.py``): a small HTTP service
that needs one secret, its API key, and can take it from two places.

Copied to a lab machine by the ``initial`` state and run there by systemd; it uses the standard
library alone.  Its settings are environment variables (the unit of the lab reads them from an
environment file):

``API_KEY``
    the secret itself, the old way: whoever reads the unit or its environment file reads the key.

``BAO_ADDR``, ``BAO_ROLE_ID_FILE``, ``BAO_SECRET_ID_FILE``, ``BAO_SECRET_MOUNT``, ``BAO_SECRET_PATH``
    the address of an OpenBao server, the two files of an AppRole identity, and the KV version 2
    mount and path of a secret whose key ``BAO_SECRET_KEY`` (``api_key`` by default) is the API key.
    The application logs in with the two identifiers and reads the secret with the token it gets;
    it reads them again when its token is about to end.  ``BAO_CACERT`` names the certificate of
    the authority of the server (the trust store of the machine by default), ``BAO_AUTH_MOUNT``
    the AppRole mount (``approle``).  With ``BAO_ADDR`` set, ``API_KEY`` is ignored.

``APP_PORT``, ``APP_NAME``
    the port it listens on (8080) and the name it answers with.

What it answers, one JSON line each:

``GET /``                the name of the service and where its key comes from;
``GET /status``          the source of the key (``openbao``, ``environment`` or ``none``), and with
                         OpenBao the role and the policies of its token, or the error of its last try;
``GET /proof?nonce=N``   ``HMAC-SHA256(key, N)`` in hexadecimal: who knows the key can check that the
                         application holds it, and the key itself never leaves.

``--tls CERT KEY`` serves ``GET /`` over TLS instead (the certificate of the bonus of the lab):
it fails at once when a file is missing or when they do not match.
"""
import argparse
import hashlib
import hmac
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_PORT = 8080
DEFAULT_TLS_PORT = 8443
DEFAULT_SECRET_KEY = "api_key"
SOURCE_OPENBAO = "openbao"
SOURCE_ENVIRONMENT = "environment"
SOURCE_NONE = "none"
#: a token is used until this many seconds before its end
RENEW_MARGIN = 20
#: after a failed login, the next try waits this long
RETRY_AFTER = 5


def proof_of(secret: str, nonce: str) -> str:
    """What ``/proof`` answers for *nonce* when the key is *secret*."""
    return hmac.new(secret.encode(), nonce.encode(), hashlib.sha256).hexdigest()


def _read_file(path: str) -> str:
    with open(path, encoding="utf-8") as stream:
        return stream.read().strip()


class Settings:
    """The settings of the application, from a mapping (``os.environ``)."""

    def __init__(self, env):
        self.name = env.get("APP_NAME") or "app"
        self.port = int(env.get("APP_PORT") or DEFAULT_PORT)
        self.api_key = env.get("API_KEY") or ""
        self.address = (env.get("BAO_ADDR") or "").rstrip("/")
        self.cacert = env.get("BAO_CACERT") or ""
        self.auth_mount = (env.get("BAO_AUTH_MOUNT") or "approle").strip("/")
        self.role_id_file = env.get("BAO_ROLE_ID_FILE") or ""
        self.secret_id_file = env.get("BAO_SECRET_ID_FILE") or ""
        self.mount = (env.get("BAO_SECRET_MOUNT") or "").strip("/")
        self.path = (env.get("BAO_SECRET_PATH") or "").strip("/")
        self.key = env.get("BAO_SECRET_KEY") or DEFAULT_SECRET_KEY

    @property
    def source(self) -> str:
        if self.address:
            return SOURCE_OPENBAO
        return SOURCE_ENVIRONMENT if self.api_key else SOURCE_NONE

    def missing(self) -> list:
        """The OpenBao settings that are not given."""
        wanted = {"BAO_ROLE_ID_FILE": self.role_id_file, "BAO_SECRET_ID_FILE": self.secret_id_file,
                  "BAO_SECRET_MOUNT": self.mount, "BAO_SECRET_PATH": self.path}
        return [name for name, value in wanted.items() if not value]


class BaoError(Exception):
    pass


def bao_request(settings: Settings, method: str, path: str, token: str = "", body=None, timeout: float = 5):
    """One call of the API of the server: the JSON document of the answer."""
    context = ssl.create_default_context(cafile=settings.cacert or None)
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(f"{settings.address}/v1/{path}", data=data, method=method)
    if token:
        request.add_header("X-Vault-Token", token)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as answer:
            text = answer.read().decode()
    except urllib.error.HTTPError as error:
        detail = error.read().decode(errors="replace")
        try:
            detail = "; ".join(json.loads(detail).get("errors") or []) or detail
        except ValueError:
            pass
        raise BaoError(f"{method} {path}: HTTP {error.code} {detail}".strip()) from None
    except (OSError, ssl.SSLError) as error:
        raise BaoError(f"{method} {path}: {error}") from None
    try:
        return json.loads(text) if text else {}
    except ValueError:
        raise BaoError(f"{method} {path}: an answer that is no JSON") from None


class KeySource:
    """Where the application takes its key, and what it knows of its OpenBao token."""

    def __init__(self, settings: Settings, clock=time.monotonic):
        self.settings = settings
        self.clock = clock
        self.lock = threading.Lock()
        self.secret = ""
        self.role = ""
        self.policies = []
        self.error = ""
        self.until = None          # the key is good until that time of the clock
        self.next_try = None

    def _login(self):
        s = self.settings
        missing = s.missing()
        if missing:
            raise BaoError("not set: " + ", ".join(missing))
        try:
            role_id, secret_id = _read_file(s.role_id_file), _read_file(s.secret_id_file)
        except OSError as error:
            raise BaoError(f"{error.filename}: {error.strerror}") from None
        login = bao_request(s, "POST", f"auth/{s.auth_mount}/login", body={"role_id": role_id, "secret_id": secret_id})
        auth = login.get("auth") or {}
        token = auth.get("client_token") or ""
        if not token:
            raise BaoError("the login gave no token")
        document = bao_request(s, "GET", f"{s.mount}/data/{s.path}", token=token)
        values = (document.get("data") or {}).get("data") or {}
        if not isinstance(values.get(s.key), str) or not values[s.key]:
            raise BaoError(f"the secret {s.mount}/{s.path} has no key {s.key}")
        self.secret = values[s.key]
        self.role = str((auth.get("metadata") or {}).get("role_name") or "")
        self.policies = sorted(auth.get("policies") or [])
        lease = int(auth.get("lease_duration") or 0)
        self.until = self.clock() + max(lease - RENEW_MARGIN, 1) if lease else None

    def refresh(self):
        """Make the key current (a login when there is none, or when the token is about to end)."""
        s = self.settings
        with self.lock:
            if s.source == SOURCE_ENVIRONMENT:
                self.secret = s.api_key
                return
            if s.source == SOURCE_NONE:
                self.secret, self.error = "", "no API key: neither API_KEY nor BAO_ADDR is set"
                return
            now = self.clock()
            if self.secret and (self.until is None or now < self.until):
                return
            if self.next_try is not None and now < self.next_try:
                return
            try:
                self._login()
                self.error, self.next_try = "", None
            except BaoError as error:
                self.secret, self.role, self.policies = "", "", []
                self.error, self.next_try = str(error), now + RETRY_AFTER

    def status(self) -> dict:
        self.refresh()
        document = {"service": self.settings.name, "source": self.settings.source, "ready": bool(self.secret)}
        if self.settings.source == SOURCE_OPENBAO:
            document.update(role=self.role, policies=self.policies, address=self.settings.address,
                            secret=f"{self.settings.mount}/{self.settings.path}")
        if self.error:
            document["error"] = self.error
        return document


def make_handler(source: KeySource):
    class Handler(BaseHTTPRequestHandler):
        server_version = "lab-app"

        def log_message(self, *_args):
            pass

        def _send(self, code: int, document: dict):
            body = (json.dumps(document, sort_keys=True) + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urllib.parse.urlsplit(self.path)
            if url.path == "/":
                self._send(200, {"service": source.settings.name, "source": source.settings.source})
            elif url.path == "/status":
                self._send(200, source.status())
            elif url.path == "/proof":
                nonce = (urllib.parse.parse_qs(url.query).get("nonce") or [""])[0]
                source.refresh()
                if not nonce:
                    self._send(400, {"error": "nonce missing"})
                elif not source.secret:
                    self._send(503, {"error": source.error or "no API key"})
                else:
                    self._send(200, {"nonce": nonce, "proof": proof_of(source.secret, nonce)})
            else:
                self._send(404, {"error": "not found"})
    return Handler


def make_tls_handler(name: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "lab-portal"

        def log_message(self, *_args):
            pass

        def do_GET(self):
            body = (json.dumps({"service": name, "tls": True}) + "\n").encode()
            self.send_response(200 if self.path == "/" else 404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return Handler


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="The demo application of the OpenBao lab.")
    parser.add_argument("--tls", nargs=2, metavar=("CERT", "KEY"),
                        help="serve GET / over TLS with this certificate and key, and nothing else")
    parser.add_argument("--port", type=int, help="the port to listen on")
    args = parser.parse_args(argv)
    settings = Settings(os.environ)
    if args.tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            context.load_cert_chain(args.tls[0], args.tls[1])
        except (OSError, ssl.SSLError) as error:
            print(f"cannot use {args.tls[0]} and {args.tls[1]}: {error}", file=sys.stderr)
            return 1
        server = ThreadingHTTPServer(("0.0.0.0", args.port or DEFAULT_TLS_PORT), make_tls_handler(settings.name))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    else:
        source = KeySource(settings)
        source.refresh()
        if source.error:
            print(f"no API key yet: {source.error}", file=sys.stderr)
        server = ThreadingHTTPServer(("0.0.0.0", args.port or settings.port), make_handler(source))
    server.daemon_threads = True
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
