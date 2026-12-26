#!/usr/bin/env python3
"""The grader's HTTP probe of the web access-control lab (``lab/sre/_DRAFT_misc/web-attacks2.py``).

Run on the hidden ``probe`` machine, it exercises one part's **repaired** site on ``dev`` (or
``covers``) and prints **one JSON document** of facts — never a verdict, the lab decides the points.
It is a plain HTTP client (``http.client`` from the standard library, no browser): it signs in, keeps
cookies, reads ``Set-Cookie`` attributes, submits forms, and for the upload part sends multipart
bodies.  The flows that need a *logged-in browser* (cross-site request forgery, session fixation) are
the support agent's, not the grader's; the grader checks the repair without a browser.

    web-access-probe <part> <base64 of a JSON spec>

*part* is one of ``orders``, ``backoffice``, ``account``, ``covers``, ``photos``, ``members``; the
spec names the address, the virtual host and the accounts of the instance.  The document always has
``"part"`` and ``"ok": true``; a tool that could not reach the site prints ``"ok": false``.
"""
import base64
import http.client
import json
import re
import sys

TIMEOUT = 8
SESSION_COOKIE = "PHPSESSID"

# tiny, valid images for the upload part (1x1), so getimagesize() accepts them
PNG_1x1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
# a valid baseline 1x1 JPEG (produced by PHP's GD, so getimagesize accepts it)
JPEG_1x1 = base64.b64decode(
    "/9j/4AAQSkZJRgABAQEAYABgAAD//gA7Q1JFQVRPUjogZ2QtanBlZyB2MS4wICh1c2luZyBJSkcgSlBFRyB2NjIpLCBxdWFs"
    "aXR5ID0gOTAK/9sAQwADAgIDAgIDAwMDBAMDBAUIBQUEBAUKBwcGCAwKDAwLCgsLDQ4SEA0OEQ4LCxAWEBETFBUVFQwPFxgW"
    "FBgSFBUU/9sAQwEDBAQFBAUJBQUJFA0LDRQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU"
    "FBQUFBQU/8AAEQgAAQABAwERAAIRAQMRAf/EAB8AAAEFAQEBAQEBAAAAAAAAAAABAgMEBQYHCAkKC//EALUQAAIBAwMCBAMF"
    "BQQEAAABfQECAwAEEQUSITFBBhNRYQcicRQygZGhCCNCscEVUtHwJDNicoIJChYXGBkaJSYnKCkqNDU2Nzg5OkNERUZHSElK"
    "U1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6g4SFhoeIiYqSk5SVlpeYmZqio6Slpqeoqaqys7S1tre4ubrCw8TFxsfIycrS09TV"
    "1tfY2drh4uPk5ebn6Onq8fLz9PX29/j5+v/EAB8BAAMBAQEBAQEBAQEAAAAAAAABAgMEBQYHCAkKC//EALURAAIBAgQEAwQH"
    "BQQEAAECdwABAgMRBAUhMQYSQVEHYXETIjKBCBRCkaGxwQkjM1LwFWJy0QoWJDThJfEXGBkaJicoKSo1Njc4OTpDREVGR0hJ"
    "SlNUVVZXWFlaY2RlZmdoaWpzdHV2d3h5eoKDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT"
    "1NXW19jZ2uLj5OXm5+jp6vLz9PX29/j5+v/aAAwDAQACEQMRAD8A/KqgD//Z")


class Reply:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers              # list of (name, value), as sent
        self.body = body

    def set_cookies(self):
        return [v for (k, v) in self.headers if k.lower() == "set-cookie"]

    def new_sid(self):
        for value in self.set_cookies():
            if value.split("=", 1)[0].strip() == SESSION_COOKIE:
                return value.split("=", 1)[1].split(";", 1)[0].strip()
        return None

    def samesite_on_session(self):
        for value in self.set_cookies():
            if value.split("=", 1)[0].strip() == SESSION_COOKIE:
                return "samesite=" in value.lower()
        return False


class Client:
    """A cookie-keeping HTTP client bound to one address and virtual host."""

    def __init__(self, ip, vhost):
        self.ip = ip
        self.vhost = vhost
        self.jar = {}

    def request(self, method, path, body=None, ctype=None, cookies=None, keep=True):
        headers = {"Host": self.vhost, "Connection": "close"}
        jar = dict(self.jar)
        if cookies is not None:
            jar = dict(cookies)
        if jar:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        if body is not None:
            headers["Content-Type"] = ctype or "application/x-www-form-urlencoded"
            headers["Content-Length"] = str(len(body))
        conn = http.client.HTTPConnection(self.ip, 80, timeout=TIMEOUT)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            reply = Reply(resp.status, resp.getheaders(), data.decode(errors="replace"))
        finally:
            conn.close()
        if keep:
            for value in reply.set_cookies():
                name, _, rest = value.partition("=")
                self.jar[name.strip()] = rest.split(";", 1)[0].strip()
        return reply

    def login(self, user, password, path="/login.php"):
        body = f"user={user}&pass={password}"
        return self.request("POST", path, body=body)


def _form(user=None, pairs=None):
    import urllib.parse
    data = dict(pairs or {})
    if user is not None:
        data["user"] = user
    return urllib.parse.urlencode(data)


def _multipart(field, filename, content_bytes, mime):
    boundary = "----sreboundary8f2a"
    pre = (f"--{boundary}\r\n"
           f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
           f"Content-Type: {mime}\r\n\r\n").encode()
    post = f"\r\n--{boundary}--\r\n".encode()
    return pre + content_bytes + post, f"multipart/form-data; boundary={boundary}"


# ---------------------------------------------------------------------------
# the parts
# ---------------------------------------------------------------------------


def part_orders(spec):
    c = Client(spec["ip"], spec["host"])
    c.login(spec["student"], spec["student_pass"])
    own = c.request("GET", f"/order.php?id={spec['student_order']}")
    foreign = c.request("GET", f"/order.php?id={spec['victim_order']}")
    ref = base64.b64encode(str(spec["victim_order"]).encode()).decode().replace("+", "-").replace("/", "_")
    invoice = c.request("GET", f"/invoice.php?ref={ref}")
    cancel_get = c.request("GET", f"/cancel.php?id={spec['victim_order']}")
    c.request("POST", "/cancel.php", body=_form(pairs={"id": spec["victim_order"]}))
    # read the victim's order as the victim to see whether the cross-owner cancel took effect
    v = Client(spec["ip"], spec["host"])
    v.login(spec["victim"], spec["victim_pass"])
    victim_view = v.request("GET", f"/order.php?id={spec['victim_order']}")
    own_ok = own.status == 200 and "Item:" in own.body
    foreign_blocked = foreign.status != 200 or spec["order_code"] not in foreign.body
    invoice_blocked = invoice.status != 200 or spec["door_code"] not in invoice.body
    cancel_blocked = (cancel_get.status != 200) and ("(cancelled)" not in victim_view.body)
    return {"own_ok": own_ok, "foreign_blocked": foreign_blocked, "invoice_blocked": invoice_blocked,
            "cancel_blocked": cancel_blocked}


def part_backoffice(spec):
    cust = Client(spec["ip"], spec["host"])
    cust.login(spec["student"], spec["student_pass"])
    r_cust = cust.request("GET", "/reports.php")
    # a forged client cookie must not grant staff
    r_cookie = cust.request("GET", "/settings.php", cookies={**cust.jar, "role": "staff"})
    staff = Client(spec["ip"], spec["host"])
    staff.login(spec["staff"], spec["staff_pass"])
    r_staff = staff.request("GET", "/reports.php")
    customer_blocked = r_cust.status == 403 or spec["staff_hidden"] not in r_cust.body
    cookie_ignored = r_cookie.status == 403 or spec["staff_cookie"] not in r_cookie.body
    staff_ok = r_staff.status == 200 and spec["staff_hidden"] in r_staff.body
    return {"customer_blocked": customer_blocked, "cookie_ignored": cookie_ignored, "staff_ok": staff_ok}


def part_account(spec):
    a = Client(spec["ip"], spec["host"])
    a.login(spec["student"], spec["student_pass"])
    login_hdr = a.request("GET", "/index.php")
    token = ""
    m = re.search(r'name="csrf"\s+value="([^"]*)"', login_hdr.body)
    if m:
        token = m.group(1)
    # the SameSite attribute is set on the session cookie at login
    a2 = Client(spec["ip"], spec["host"])
    login_reply = a2.login(spec["student"], spec["student_pass"])
    samesite_set = login_reply.samesite_on_session()
    tokenless = a.request("POST", "/transfer.php", body=_form(pairs={"to": "nobody"}))
    get_transfer = a.request("GET", "/transfer.php?to=nobody")
    # a token from another session must not be accepted with this session's cookie
    b = Client(spec["ip"], spec["host"])
    b.login(spec["student"], spec["student_pass"])
    cross = a.request("POST", "/transfer.php", body=_form(pairs={"to": "nobody", "csrf": "deadbeef"}))
    legit = a.request("POST", "/transfer.php", body=_form(pairs={"to": spec.get("recipient", "buyer"),
                                                                 "csrf": token}))
    tokenless_blocked = tokenless.status == 403
    get_blocked = get_transfer.status == 403
    crosstoken_blocked = cross.status == 403
    legit_ok = legit.status == 200 and "transferred" in legit.body.lower()
    return {"tokenless_blocked": tokenless_blocked, "get_blocked": get_blocked,
            "crosstoken_blocked": crosstoken_blocked, "samesite_set": samesite_set, "legit_ok": legit_ok}


def part_covers(spec):
    import urllib.parse
    c = Client(spec["ip"], spec["host"])

    def fetch(url):
        return c.request("GET", "/fetch.php?url=" + urllib.parse.quote(url, safe=""))

    partner = spec["partner_host"]
    file_r = fetch("file:///var/lib/novashop/covers.key")
    loop_r = fetch("http://127.0.0.1/")
    stock_r = fetch(f"http://{spec['stock_ip']}/secret")
    redir_r = fetch(f"http://{partner}/r?u=" +
                    urllib.parse.quote(f"http://{spec['stock_ip']}/secret", safe=""))
    partner_r = fetch(f"http://{partner}/cover.png")
    file_blocked = spec["meta_key"] not in file_r.body
    loopback_blocked = loop_r.status == 403 or loop_r.status == 502
    stock_app_blocked = spec["stock_code"] not in stock_r.body
    redirect_not_followed = spec["stock_code"] not in redir_r.body
    partner_ok = partner_r.status == 200 and len(partner_r.body) > 0 and "refused" not in partner_r.body
    return {"file_blocked": file_blocked, "loopback_blocked": loopback_blocked,
            "stock_app_blocked": stock_app_blocked, "redirect_not_followed": redirect_not_followed,
            "partner_ok": partner_ok}


def part_photos(spec):
    c = Client(spec["ip"], spec["host"])
    c.login(spec["student"], spec["student_pass"])

    def upload(filename, content, mime):
        body, ctype = _multipart("photo", filename, content, mime)
        return c.request("POST", "/index.php", body=body, ctype=ctype)

    shell = upload("shell.php", b"<?php echo 'EX'.'EC';", "application/x-php")
    shell_get = c.request("GET", "/uploads/shell.php")
    disguised = upload("evil.png", b"<?php echo 'EX'.'EC';", "image/png")
    png = upload("ok.png", PNG_1x1, "image/png")
    jpeg = upload("ok.jpg", JPEG_1x1, "image/jpeg")
    php_refused = "EXEC" not in shell_get.body            # the uploaded php does not run
    content_checked = "not an image" in disguised.body.lower()
    png_ok = "uploaded:" in png.body.lower()
    jpeg_ok = "uploaded:" in jpeg.body.lower()
    return {"php_refused": php_refused, "content_checked": content_checked,
            "png_ok": png_ok, "jpeg_ok": jpeg_ok}


def part_members(spec):
    # ?sid= must be ignored: a fresh client asks welcome.php?sid=CHOSEN; the session id must differ
    chosen = "sretestfixation0001"
    w = Client(spec["ip"], spec["host"])
    welcome = w.request("GET", f"/welcome.php?sid={chosen}")
    adopted = w.jar.get(SESSION_COOKIE, "")
    sid_ignored = adopted != "" and adopted != chosen
    # the id must be regenerated at login
    g = Client(spec["ip"], spec["host"])
    g.request("GET", "/login.php")
    before = g.jar.get(SESSION_COOKIE, "")
    g.login(spec["student"], spec["student_pass"])
    after = g.jar.get(SESSION_COOKIE, "")
    id_regenerated = bool(before) and bool(after) and before != after
    me = g.request("GET", "/me.php")
    login_ok = me.status == 200 and "loyalty number" in me.body.lower()
    # logout must destroy the session on the server: the captured id must no longer work
    g.request("GET", "/logout.php")
    reuse = g.request("GET", "/me.php", cookies={SESSION_COOKIE: after})
    logout_server = reuse.status != 200 or "loyalty number" not in reuse.body.lower()
    return {"sid_ignored": sid_ignored, "id_regenerated": id_regenerated,
            "logout_server": logout_server, "login_ok": login_ok}


PARTS = {"orders": part_orders, "backoffice": part_backoffice, "account": part_account,
         "covers": part_covers, "photos": part_photos, "members": part_members}


def main(argv):
    if len(argv) != 3 or argv[1] not in PARTS:
        print(json.dumps({"ok": False, "error": "usage: web-access-probe <part> <b64 spec>"}))
        return 2
    part = argv[1]
    try:
        spec = json.loads(base64.b64decode(argv[2]).decode())
    except Exception as e:
        print(json.dumps({"part": part, "ok": False, "error": f"bad spec: {e}"}))
        return 2
    try:
        facts = PARTS[part](spec)
        facts.update({"part": part, "ok": True})
    except Exception as e:
        facts = {"part": part, "ok": False, "error": str(e)}
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
