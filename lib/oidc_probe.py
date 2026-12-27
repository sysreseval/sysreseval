#!/usr/bin/env python3
"""The grader's browser of the single sign-on lab (``lab/sre/_DRAFT_dummy/sso.py``).

Usage: oidc-probe PART SPECIFICATION      (PART: provider, site, sites, apps, saml; the specification: a JSON
                                           object in base64)

Copied to the hidden machine ``probe`` by the ``initial`` state, run there by ``grade()`` through
``lib/oidc.py`` (``probe_cmd()`` / ``parse_probe()``).  It signs in as the people of the company do, one fresh
:class:`Browser` per person, and prints one JSON object of facts: what each page answered, never a judgement.
A step that fails leaves its fact out and its reason in ``errors``.  Standard library alone; the authority of
the lab is in the trust store of the machine.
"""
import base64
import html
import html.parser
import http.cookiejar
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 10
MAX_HOPS = 25
# the forms a person only has to accept: SAML messages, and LemonLDAP's questions (share the information of
# the account with a new application, close every session)
AUTOMATIC = {"SAMLResponse", "SAMLRequest", "confirm"}
SESSION_COOKIE = "lemonldap"        # the session of a LemonLDAP portal
_FACT_RE = re.compile(r"^(login|name|mail): (.*)$", re.M)


class _Forms(html.parser.HTMLParser):
    """The forms of a page: action, method and named fields (a field without a value: '')."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self._open = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.forms.append({"action": a.get("action") or "", "method": (a.get("method") or "get").lower(),
                               "fields": {}, "password": None})
            self._open = True
        elif tag in ("input", "button") and self._open:
            form, name = self.forms[-1], a.get("name")
            if (a.get("type") or "").lower() == "password":
                form["password"] = name
            if name and (a.get("type") or "").lower() not in ("submit", "button", "checkbox", "radio"):
                form["fields"][name] = a.get("value") or ""

    def handle_endtag(self, tag):
        if tag == "form":
            self._open = False


class Page:
    """One reply: ``url``, ``status``, ``headers`` (an email.message.Message), ``body``."""

    def __init__(self, url, status, headers, body):
        self.url, self.status, self.headers, self.body = url, status, headers, body

    @property
    def location(self):
        value = self.headers.get("Location")
        return urllib.parse.urljoin(self.url, value) if value and self.status in (301, 302, 303, 307, 308) else None

    def forms(self):
        parser = _Forms()
        parser.feed(self.body)
        return parser.forms

    def login_form(self):
        """The form that asks who the user is.  The menu of a portal, once signed in, has a form with password
        fields too, to change the password: it is not a login page."""
        return next((f for f in self.forms() if f["password"] and {"user", "password"} <= f["fields"].keys()), None)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Browser:
    """Keeps its cookies, follows the redirects one by one, fills the login page of a provider."""

    def __init__(self, cafile=None):
        self.jar = http.cookiejar.CookieJar()
        self.trace = []                 # (status, url) of every request
        self.passwords = 0              # how many times a login page was filled
        context = ssl.create_default_context(cafile=cafile)
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect, urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(self.jar))

    def request(self, url, form=None, headers=None):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        request = urllib.request.Request(url, data=data, headers={"User-Agent": "Mozilla/5.0", "Accept": "text/html",
                                                                  **(headers or {})})
        try:
            reply = self._opener.open(request, timeout=TIMEOUT)
        except urllib.error.HTTPError as error:
            reply = error
        with reply:
            page = Page(url, reply.status, reply.headers, reply.read().decode(errors="replace"))
        self.trace.append((page.status, url))
        return page

    def submit(self, page, form, values=None):
        fields = {**form["fields"], **(values or {})}
        url = urllib.parse.urljoin(page.url, form["action"])
        if form["method"] == "post":
            return self.request(url, form=fields)
        base = url.partition("?")[0]
        return self.request(f"{base}?{urllib.parse.urlencode(fields)}")

    def open(self, url, user=None, password=None, stop=None, form=None, headers=None):
        """Open *url* as a person does: redirects followed, the login page filled once with *user* and
        *password* (left as it is without them), the pages that post themselves posted.  A redirect to
        an address that starts with *stop* is not followed: its page is returned."""
        page = self.request(url, form=form, headers=headers)
        filled = False
        for _ in range(MAX_HOPS):
            target = page.location
            if target:
                if stop and target.startswith(stop):
                    return page
                page = self.request(target)
                continue
            login = page.login_form()
            if login:
                if filled or user is None:
                    return page
                filled = True
                self.passwords += 1
                page = self.submit(page, login, {"user": user, login["password"]: password})
                continue
            posted = next((f for f in page.forms() if AUTOMATIC & f["fields"].keys()), None)
            if posted:
                page = self.submit(page, posted)
                continue
            return page
        raise RuntimeError(f"more than {MAX_HOPS} pages from {url}")


# ---------------------------------------------------------------------------
# the parts
# ---------------------------------------------------------------------------


class Facts(dict):
    """The document to print; :meth:`step` runs one step and keeps the reason of its failure."""

    def step(self, name, function, *args, **kwargs):
        try:
            self[name] = function(*args, **kwargs)
        except Exception as error:
            self.setdefault("errors", {})[name] = f"{type(error).__name__}: {error}"[:300]
        return self.get(name)


def shown(page):
    """What a page of the lab tells of its visitor (``login: ...``, ``name: ...``, ``mail: ...``)."""
    return {"status": page.status, "url": page.url.partition("?")[0], "asked": page.login_form() is not None,
            **{key: html.unescape(value.strip()) for key, value in _FACT_RE.findall(page.body)}}


def visit(url, person=None, headers=None):
    """*url* opened by a new browser, signed in as *person* when it is asked to."""
    browser = Browser()
    page = browser.open(url, *(person or ()), headers=headers)
    return {**shown(page), "passwords": browser.passwords}


def reopened(browser, url):
    """Whether *url* is still open to *browser* without any new sign-in: the first answer alone counts."""
    page = browser.request(url)
    return {"status": page.status, "elsewhere": bool(page.location)}


def portal_login(url, person):
    browser = Browser()
    page = browser.open(url, *person)
    return {"status": page.status, "passwords": browser.passwords, "refused": page.login_form() is not None,
            "session": any(c.name == SESSION_COOKIE for c in browser.jar)}


def app_login(base, person, me="/me"):
    """A sign-in at the given application: where it ends, then what the application knows of the user."""
    browser = Browser()
    page = browser.open(base + "/login", *person)
    reply = browser.request(base + me)
    try:
        user = json.loads(reply.body)
    except ValueError:
        user = {}
    return {"end": page.url.partition("?")[0], "status": page.status, "passwords": browser.passwords,
            "me": reply.status, "user": user}


def get_json(url, headers=None):
    page = Browser().request(url, headers=headers)
    return json.loads(page.body) if page.status == 200 else {"status": page.status}


def key_set(portal):
    document = get_json(portal + ".well-known/openid-configuration")
    keys = get_json(document["jwks_uri"]).get("keys", [])
    return {"issuer": document.get("issuer"), "keys": [{k: key.get(k) for k in ("kty", "use", "kid")} for key in keys]}


def authorize(portal, person, client_id, redirect_uri):
    """A sign-in asked with *redirect_uri*: does the provider send a code there?"""
    query = urllib.parse.urlencode({"response_type": "code", "scope": "openid", "client_id": client_id,
                                    "redirect_uri": redirect_uri, "state": "probe", "nonce": "probe"})
    browser = Browser()
    page = browser.open(f"{portal}oauth2/authorize?{query}", *person, stop=redirect_uri)
    return {"passwords": browser.passwords, "sent": (page.location or "").startswith(redirect_uri)}


def provider(spec, facts):
    """Part 3: a LemonLDAP provider and the application that uses it."""
    portal = spec["portal"]
    facts.step("member", portal_login, portal, spec["member"])
    facts.step("demo", portal_login, portal, spec["demo"])
    facts.step("keys", key_set, portal)
    facts.step("app_member", app_login, spec["app"], spec["member"])
    facts.step("app_other", app_login, spec["app"], spec["other"])
    facts.step("elsewhere", authorize, portal, spec["member"], spec["client_id"], spec["elsewhere"])


def site(spec, facts):
    """Part 4: a site whose Apache signs its users in."""
    base = spec["base"]
    facts.step("member", visit, base + spec["page"], spec["member"])
    facts.step("other", visit, base + spec["page"], spec["other"])
    facts.step("group_member", visit, base + spec["group_page"], spec["member"])
    facts.step("group_other", visit, base + spec["group_page"], spec["other"])
    facts.step("public", visit, base + spec["public"])

    def forged():
        browser = Browser()
        browser.open(base + spec["page"], *spec["member"])
        return shown(browser.request(base + spec["page"], headers={name: spec["forged"] for name in spec["headers"]}))
    facts.step("forged", forged)


def sites(spec, facts):
    """Part 5: two sites, one sign-in, one sign-out."""
    browser = Browser()
    first, second = spec["sites"]

    def sign_in(address):
        page = browser.open(address + spec["page"], *spec["member"])
        return {**shown(page), "passwords": browser.passwords}
    facts.step("first", sign_in, first)
    facts.step("second", sign_in, second)

    def sign_out():
        page = browser.open(first + spec["logout"])
        return {"status": page.status, "url": page.url.partition("?")[0]}
    facts.step("goodbye", sign_out)
    facts.step("first_after", reopened, browser, first + spec["page"])
    facts.step("second_after", reopened, browser, second + spec["page"])
    facts.step("provider_after", lambda: {"asked": browser.open(spec["portal"]).login_form() is not None})


def bearer(url, token):
    return Browser().request(url, headers={"Authorization": f"Bearer {token}"}).status


def stolen_code(base, person):
    """A code obtained by one browser, given back by another one: is that one signed in?"""
    victim, thief = Browser(), Browser()
    page = thief.open(base + "/login", *person, stop=base + "/callback")
    victim.open(page.location)
    return {"code": bool(page.location), "signed_in": victim.request(base + "/me").status == 200}


def apps(spec, facts):
    """Part 6: the applications of the tickets, and the forged tokens they must still refuse."""
    for name, app in spec["apps"].items():
        found = facts[name] = Facts()
        found.step("member", app_login, app["base"], spec["member"])
        found.step("other", app_login, app["base"], spec["other"])
        found.step("tokens", lambda: {key: bearer(app["base"] + "/api/me", t) for key, t in app["tokens"].items()})
        found.step("stolen", stolen_code, app["base"], spec["member"])


def saml(spec, facts):
    """Bonus: a site that signs its users in by SAML."""
    base = spec["base"]
    facts.step("member", visit, base + spec["page"], spec["member"])
    facts.step("group_member", visit, base + spec["group_page"], spec["member"])
    facts.step("group_other", visit, base + spec["group_page"], spec["other"])

    def after_portal():
        browser = Browser()
        browser.open(spec["portal"], *spec["member"])
        page = browser.open(base + spec["page"], *spec["member"])
        return {**shown(page), "passwords": browser.passwords}
    facts.step("after_portal", after_portal)


PARTS = {"provider": provider, "site": site, "sites": sites, "apps": apps, "saml": saml}


def main(argv):
    if len(argv) != 3 or argv[1] not in PARTS:
        print(__doc__, file=sys.stderr)
        return 2
    facts = Facts()
    PARTS[argv[1]](json.loads(base64.b64decode(argv[2])), facts)
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
