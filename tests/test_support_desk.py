"""Unit tests of lib/support_desk.py (the help desk's browser-driving worker, a string program)."""
import ast
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import support_desk as sd  # noqa: E402


def test_the_program_is_valid_python():
    prog = sd.desk_program(['http://account.shop.test/desk-login.php',
                            'http://members.shop.test/desk-login.php'])
    ast.parse(prog)


def test_the_login_urls_are_baked_in():
    prog = sd.desk_program(['http://account.shop.test/desk-login.php'])
    assert 'http://account.shop.test/desk-login.php' in prog
    # the worker opens the tickets, signs in, then opens them again (CSRF needs the session set first)
    assert prog.count('for url in tickets') >= 2
    assert 'for url in LOGIN_URLS' in prog


def test_firefox_prefs_make_a_vulnerable_cookie_baseline():
    prefs = sd.firefox_prefs()
    assert 'network.cookie.sameSite.laxByDefault", false' in prefs
    assert 'toolkit.telemetry.enabled", false' in prefs


def test_install_writes_the_program_and_profile():
    class FakeNS:
        def __init__(self):
            self.files = {}
            self.cmds = []

        def file(self, machine, name, content, permissions=0o644, owner='root:root', **kw):
            self.files[name] = content

        def cmd(self, machine, command, **kw):
            self.cmds.append(command)

    ns = FakeNS()
    sd.install_desk(ns, 'support', ['http://account.shop.test/desk-login.php'])
    assert sd.DESK_PROGRAM in ns.files and f"{sd.PROFILE}/user.js" in ns.files
    assert any('setsid' in c and sd.DESK_PROGRAM in c for c in ns.cmds)


def test_submit_ticket_cmd_is_a_post():
    cmd = sd.submit_ticket_cmd('10.0.0.5', 'http://attacker.test/x')
    assert '10.0.0.5/ticket' in cmd and 'url=http://attacker.test/x' in cmd


@pytest.mark.skipif(shutil.which('python3') is None, reason='needs python3')
def test_the_program_compiles():
    prog = sd.desk_program(['http://x/y'])
    r = subprocess.run([sys.executable, '-c', 'import ast,sys; ast.parse(sys.stdin.read())'],
                       input=prog, text=True, capture_output=True)
    assert r.returncode == 0, r.stderr
