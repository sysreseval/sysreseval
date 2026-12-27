"""Single sign-on: OAuth 2, OpenID Connect and SAML with LemonLDAP::NG and Apache (image ``web13``).

Used by the lab ``lab/sre/_DRAFT_dummy/sso.py``.

- **tokens**: :func:`generate_signing_key`, :func:`jwks`, :func:`sign_token` (deterministic: the same claims
  and key give the same token on every pass of ``grade()``), :func:`read_token`, :func:`token_signed_by`;
- **the provider** (LemonLDAP::NG 2.21): :class:`Client` → :func:`provider_config`, the document that
  ``lemonldap-ng-cli merge`` loads in one go; :func:`provider_portal_site` and :func:`provider_api_site`, its
  Apache sites; :func:`directory_ldif`, the people and the groups it reads;
- **SAML**: :func:`sp_metadata`, the description of a service provider made of mod_auth_mellon;
- **the clients**: :func:`app_config`, the file of the given application ``lib/oidc_app.py``;
- **grading**: :func:`probe_cmd` → :func:`parse_probe` → :func:`at` (the tool ``lib/oidc_probe.py``, a browser
  that signs in), :func:`oidc_directives_cmd` → :func:`parse_directives` (the ``OIDC…`` directives of the enabled
  configuration of Apache), :func:`parse_token_reply` (a reply of the token endpoint saved in a file).

Facts measured with LemonLDAP::NG 2.21.2, mod_auth_openidc 2.4.17 and mod_auth_mellon 0.19.1:

- a client registered by the command line has **no** signature algorithm: ``…IDTokenSignAlg RS256`` must be
  set, else the token endpoint answers ``server_error`` (``JWT: missing 'alg'`` in the log);
- the claims of a client ignore the scopes unless ``oidcServiceIgnoreScopeForClaims`` is 0;
- a wrong PKCE verifier uses the authorization code up;
- a running portal reads a new configuration at a request, ``checkTime`` (1 s) after the last look.
"""
import base64
import functools
import hashlib
import hmac
import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from openldap import render_base_ldif, render_entry_ldif, render_ou_ldif, render_service_account_ldif, ssha_hash

LIB = Path(__file__).resolve().parent
PROBE_PATH = "/usr/local/sbin/oidc-probe"
PROBE_PARTS = ("provider", "site", "sites", "apps", "saml")
APP_PATH = "/opt/lab-app/app.py"
CA_FILE = "/usr/local/share/ca-certificates/company-ca.crt"
FIREFOX_POLICIES = "/etc/firefox/policies/policies.json"  # read by firefox-esr too, unlike /etc/firefox-esr
CLI = "/usr/share/lemonldap-ng/bin/lemonldap-ng-cli"
PORTAL_ROOT = "/usr/share/lemonldap-ng/portal/htdocs"
API_ROOT = "/usr/share/lemonldap-ng/manager/api"
API_PATH = "/api/v1/providers/oidc/rp"
API_PORT = 8443


# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------


def b64url(data) -> str:
    """base64url without padding, as in a JWT (*data*: bytes or text)."""
    return base64.urlsafe_b64encode(data.encode() if isinstance(data, str) else data).decode().rstrip("=")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def generate_signing_key(bits: int = 2048) -> Tuple[str, str]:
    """``(private_pem, public_pem)`` of a fresh RSA key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    public = key.public_key().public_bytes(serialization.Encoding.PEM,
                                           serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return private, public


def jwk(public_pem: str, kid: str) -> dict:
    """The public key as an entry of a key set."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    numbers = load_pem_public_key(public_pem.encode()).public_numbers()

    def number(value: int) -> str:
        return b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))

    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": number(numbers.n), "e": number(numbers.e)}


def jwks(keys: Mapping[str, str]) -> dict:
    """The key set of ``{kid: public_pem}``."""
    return {"keys": [jwk(pem, kid) for kid, pem in keys.items()]}


@functools.lru_cache(maxsize=32)
def _private_key(pem: str):
    """The key of a private PEM: loading one checks its primes (70 ms), and the same few keys sign every token."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    return load_pem_private_key(pem.encode(), password=None)


def sign_token(claims: dict, key: str, kid: Optional[str], alg: str = "RS256") -> str:
    """A signed token.  *alg* ``RS256``: *key* is a private PEM (PKCS #1 v1.5: always the same signature);
    ``HS256``: *key* is the shared secret (the attack with the public key of the provider as the secret);
    ``none``: no signature."""
    header = {"alg": alg, "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    signed = ".".join(b64url(json.dumps(part, sort_keys=True, separators=(",", ":"))) for part in (header, claims))
    if alg == "none":
        return signed + "."
    if alg == "HS256":
        return f"{signed}.{b64url(hmac.new(key.encode(), signed.encode(), hashlib.sha256).digest())}"
    if alg != "RS256":
        raise ValueError(f"not an algorithm of this lab: {alg!r}")
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    return f"{signed}.{b64url(_private_key(key).sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256()))}"


def altered_token(token: str, **claims) -> str:
    """*token* with some claims changed and its signature left as it was."""
    header, payload, signature = token.split(".")
    changed = {**json.loads(b64url_decode(payload)), **claims}
    return f"{header}.{b64url(json.dumps(changed, sort_keys=True, separators=(',', ':')))}.{signature}"


def read_token(token) -> Tuple[dict, dict]:
    """``(header, claims)`` of a token, **not verified**; two empty dicts for anything else."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        return {}, {}
    try:
        header, claims = (json.loads(b64url_decode(p)) for p in parts[:2])
    except ValueError:
        return {}, {}
    return (header, claims) if isinstance(header, dict) and isinstance(claims, dict) else ({}, {})


def token_signed_by(token, public_pem: str) -> bool:
    """The token carries an RS256 signature of the key *public_pem*."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    if read_token(token)[0].get("alg") != "RS256":
        return False
    signed, _, signature = token.rpartition(".")
    try:
        load_pem_public_key(public_pem.encode()).verify(b64url_decode(signature), signed.encode(),
                                                        padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError):
        return False
    return True


def audiences(claims: dict) -> List[str]:
    """The ``aud`` claim as a list (the standard allows one text or a list)."""
    aud = claims.get("aud")
    return [aud] if isinstance(aud, str) else [a for a in aud if isinstance(a, str)] if isinstance(aud, list) else []


def parse_token_reply(text: Optional[str]) -> dict:
    """The JSON object a token endpoint answered, saved in a file (``{}`` for anything else): the text may hold
    the headers of ``curl -i`` before it."""
    text = text or ""
    start = text.find("{")
    if start < 0:
        return {}
    try:
        document, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return {}
    return document if isinstance(document, dict) else {}


# ---------------------------------------------------------------------------
# the provider
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Client:
    """An application registered at the provider (a *relying party* of LemonLDAP)."""
    client_id: str
    redirect_uris: Tuple[str, ...]
    secret: Optional[str] = None                   # None: a public client, PKCE required
    claims: Mapping[str, str] = field(default_factory=dict)   # {claim: variable of the session}
    scopes: Mapping[str, str] = field(default_factory=dict)   # {scope: the claims it gives, separated by spaces}
    code_seconds: int = 0                          # the life of an authorization code (0: the default, 60 s)


def _client_options(client: Client) -> dict:
    prefix = "oidcRPMetaDataOptions"
    options = {"ClientID": client.client_id, "IDTokenSignAlg": "RS256", "BypassConsent": 1,
               "RedirectUris": " ".join(client.redirect_uris)}
    if client.secret is None:
        options.update(Public=1, RequirePKCE=1)
    else:
        options["ClientSecret"] = client.secret
    if client.code_seconds:
        options["AuthorizationCodeExpiration"] = client.code_seconds
    return {prefix + key: value for key, value in options.items()}


def provider_config(portal: str, domain: str, directory: dict, key: Tuple[str, str], kid: str,
                    clients: Sequence[Client], macros: Mapping[str, str] = None, saml: Tuple[str, str] = ("", ""),
                    service_providers: Mapping[str, str] = None, saml_attributes: Mapping[str, str] = None) -> dict:
    """The settings of a provider, a document for ``lemonldap-ng-cli merge``.

    *directory*: ``{"server", "base", "groups", "dn", "password"}``; *key*: the ``(private, public)`` pair of
    :func:`generate_signing_key`; *macros*: ``{name: value}``, constant variables of every session;
    *saml*: ``(certificate, private key)`` of the assertions; *service_providers*: ``{name: metadata}``;
    *saml_attributes*: ``{variable: attribute}``."""
    private, public = key
    config = {
        # a cookie of its own: another portal of the domain, with the default name, would take its place
        "portal": portal, "domain": domain, "securedCookie": 1, "cookieName": "company",
        "portalDisplayRegister": 0, "portalDisplayResetPassword": 0, "portalDisplayChangePassword": 0,
        "authentication": "LDAP", "userDB": "Same", "passwordDB": "Null", "registerDB": "Null",
        "ldapServer": directory["server"], "ldapBase": directory["base"], "ldapGroupBase": directory["groups"],
        "managerDn": directory["dn"], "managerPassword": directory["password"],
        "macros": {name: json.dumps(value) for name, value in (macros or {}).items()},
        "issuerDBOpenIDConnectActivation": 1, "oidcServicePrivateKeySig": private, "oidcServicePublicKeySig": public,
        "oidcServiceKeyIdSig": kid, "oidcServiceIgnoreScopeForClaims": 0,
        "oidcRPMetaDataOptions": {c.client_id: _client_options(c) for c in clients},
        "oidcRPMetaDataExportedVars": {c.client_id: dict(c.claims) for c in clients},
        "oidcRPMetaDataOptionsExtraClaims": {c.client_id: dict(c.scopes) for c in clients},
    }
    if service_providers:
        config.update({
            "issuerDBSAMLActivation": 1, "samlServicePrivateKeySig": saml[1], "samlServicePublicKeySig": saml[0],
            "samlSPMetaDataXML": {n: {"samlSPMetaDataXML": xml} for n, xml in service_providers.items()},
            "samlSPMetaDataExportedAttributes": {
                n: {variable: f"1;{attribute};;" for variable, attribute in (saml_attributes or {}).items()}
                for n in service_providers},
        })
    return config


_TLS_LINES = """    SSLEngine on
    SSLCertificateFile {cert}
    SSLCertificateKeyFile {key}
"""

_PORTAL_SITE = """<VirtualHost *:443>
    ServerName {host}
{tls}    DocumentRoot {root}
    <Directory {root}>
        Require all granted
        Options +ExecCGI +FollowSymLinks
    </Directory>
    RewriteEngine On
    RewriteCond "%{{REQUEST_URI}}" "!^/(?:(?:static|javascript|favicon).*|.*\\.fcgi(?:/.*)?)$"
    RewriteRule "^/(.+)$" "/index.fcgi/$1" [PT]
    <Files *.fcgi>
        SetHandler fcgid-script
        CGIPassAuth On
        Options +ExecCGI
    </Files>
    DirectoryIndex index.fcgi
</VirtualHost>
# a portal process takes 100 MB: few of them, but more than one (a portal that closes the session of a site
# waits for the site, which may ask the portal its keys)
FcgidMaxProcesses 5
FcgidMaxProcessesPerClass 3
"""

_API_SITE = """Listen {port}
<VirtualHost *:{port}>
    ServerName {host}
{tls}    DocumentRoot {root}
    RewriteEngine On
    RewriteRule "^/(.+)$" "/api.fcgi/$1" [PT]
    <Files *.fcgi>
        SetHandler fcgid-script
        Options +ExecCGI
    </Files>
    <Location />
        Require all denied
    </Location>
    # the clients of these sites alone, for the account that manages them
    <LocationMatch "^(/api\\.fcgi)?{path}(/({names}))?$">
        AuthType Basic
        AuthName "Client registrations"
        AuthUserFile {users}
        Require valid-user
    </LocationMatch>
</VirtualHost>
"""


def tls_lines(cert: str, key: str) -> str:
    return _TLS_LINES.format(cert=cert, key=key)


def provider_portal_site(host: str, cert: str, key: str) -> str:
    """The Apache site of a LemonLDAP portal, over HTTPS."""
    return _PORTAL_SITE.format(host=host, root=PORTAL_ROOT, tls=tls_lines(cert, key))


def provider_api_site(host: str, cert: str, key: str, names: Sequence[str], users_file: str) -> str:
    """The Apache site of the administration API, open to the clients *names* only."""
    if not names or not all(re.fullmatch(r"[a-z0-9-]+", n) for n in names):
        raise ValueError(f"bad client names {names!r}")
    return _API_SITE.format(host=host, root=API_ROOT, tls=tls_lines(cert, key), port=API_PORT, path=API_PATH,
                            names="|".join(names), users=users_file)


def basic_auth_line(user: str, password: str) -> str:
    """A line of an Apache password file."""
    return f"{user}:{{SHA}}{base64.b64encode(hashlib.sha1(password.encode()).digest()).decode()}\n"


def suffix_of(domain: str) -> str:
    """``acme.example`` → ``dc=acme,dc=example``."""
    return ",".join(f"dc={label}" for label in domain.split("."))


@dataclass(frozen=True)
class Person:
    login: str
    first_name: str
    last_name: str
    mail: str
    password: str

    @property
    def name(self) -> str:
        return f"{self.first_name} {self.last_name}"


def directory_ldif(domain: str, people: Sequence[Person], groups: Mapping[str, Sequence[str]], service_dn: str,
                   service_password: str) -> str:
    """The entries of the company's directory: ``ou=people`` (inetOrgPerson), ``ou=groups`` (groupOfNames) and
    the account *service_dn* that a provider uses to read them."""
    suffix = suffix_of(domain)
    ldif = (render_base_ldif(suffix, domain) + render_ou_ldif(suffix, "people") + render_ou_ldif(suffix, "groups")
            + render_ou_ldif(suffix, "services")
            + render_service_account_ldif(service_dn, ssha_hash(service_password), "reads the people and the groups"))
    for p in people:
        ldif += render_entry_ldif(f"uid={p.login},ou=people,{suffix}", [
            ("objectClass", ["top", "inetOrgPerson"]), ("uid", p.login), ("cn", p.name), ("givenName", p.first_name),
            ("sn", p.last_name), ("mail", p.mail), ("userPassword", ssha_hash(p.password))])
    for name, members in groups.items():
        ldif += render_entry_ldif(f"cn={name},ou=groups,{suffix}", [
            ("objectClass", ["top", "groupOfNames"]), ("cn", name),
            ("member", [f"uid={m},ou=people,{suffix}" for m in members])])
    return ldif


# ---------------------------------------------------------------------------
# SAML
# ---------------------------------------------------------------------------

_SP_METADATA = """<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor entityID="{entity}" xmlns="urn:oasis:names:tc:SAML:2.0:metadata" \
xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true" \
protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </KeyDescriptor>
    <SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{endpoint}/logout"/>
    <AssertionConsumerService index="0" isDefault="true" \
Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{endpoint}/postResponse"/>
  </SPSSODescriptor>
</EntityDescriptor>
"""


def sp_metadata(entity: str, endpoint: str, cert_pem: str) -> str:
    """The metadata of a service provider made of mod_auth_mellon (``MellonEndpointPath`` at *endpoint*)."""
    body = "".join(line for line in cert_pem.splitlines() if line and not line.startswith("-----"))
    return _SP_METADATA.format(entity=entity, endpoint=endpoint, cert=body)


# ---------------------------------------------------------------------------
# the given application and the grader's tool
# ---------------------------------------------------------------------------


def app_config(sections: Mapping[str, Mapping[str, object]]) -> str:
    """The configuration file of ``lib/oidc_app.py``: ``{section: {setting: value}}``."""
    return "\n".join(f"[{name}]\n" + "".join(f"{key} = {value}\n" for key, value in settings.items())
                     for name, settings in sections.items())


def app_source() -> str:
    return (LIB / "oidc_app.py").read_text()


def probe_source() -> str:
    return (LIB / "oidc_probe.py").read_text()


def firefox_policies(ca_file: str = CA_FILE) -> str:
    """Firefox accepts the certificates of the authority *ca_file* and opens without its welcome pages."""
    return json.dumps({"policies": {
        "Certificates": {"Install": [ca_file]}, "DisableTelemetry": True, "DontCheckDefaultBrowser": True,
        "OverrideFirstRunPage": "", "OverridePostUpdatePage": "", "OfferToSaveLogins": False}}, indent=2) + "\n"


def probe_cmd(part: str, spec: dict) -> str:
    """The command that asks the tool for *part*, on the machine where it was copied."""
    if part not in PROBE_PARTS:
        raise ValueError(f"not a part of the tool: {part!r}")
    encoded = base64.b64encode(json.dumps(spec, sort_keys=True).encode()).decode()
    return f"python3 {PROBE_PATH} {part} {encoded}"


def parse_probe(out: Optional[str]) -> dict:
    """The document the tool printed (``{}`` for anything else)."""
    for line in reversed((out or "").strip().splitlines()):
        if line.startswith("{"):
            try:
                document = json.loads(line)
            except ValueError:
                return {}
            return document if isinstance(document, dict) else {}
    return {}


def at(document, *path, default=None):
    """The value at *path* in nested objects, *default* when a step is missing."""
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return default
        document = document[key]
    return document


# ---------------------------------------------------------------------------
# the configuration of mod_auth_openidc
# ---------------------------------------------------------------------------

_DIRECTIVE_RE = re.compile(r"\s*(OIDC[A-Z]+)\s+(.*?)\s*", re.I)     # Apache does not mind the case


def oidc_directives_cmd() -> str:
    """The ``OIDC…`` lines of the configuration Apache has enabled, when it accepts it."""
    dirs = " ".join(shlex.quote(f"/etc/apache2/{d}") for d in ("mods-enabled", "conf-enabled", "sites-enabled"))
    return (f"apache2ctl configtest >/dev/null 2>&1 && "
            f"find -L {dirs} /etc/apache2/apache2.conf -type f -exec grep -hiE '^[[:space:]]*OIDC[A-Za-z]+[[:space:]]' "
            "{} +")


def parse_directives(out: Optional[str]) -> Dict[str, List[str]]:
    """``{directive in lower case: [its values, without their quotes]}``."""
    found: Dict[str, List[str]] = {}
    for line in (out or "").splitlines():
        m = _DIRECTIVE_RE.fullmatch(line)
        if m:
            found.setdefault(m.group(1).lower(), []).append(m.group(2).strip("\"'"))
    return found
