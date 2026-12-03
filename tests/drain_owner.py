"""Who owns a file of the local drain, and who reads it: helpers of the tests (not collected).

The rules of ``SRE/local_drain.py`` and of ``sre set-drain`` are about three users: root, the
``sre`` account (whose rights the code of a lab has) and whoever else.  A test is one user.
Run as root, it makes the file the account's for real (another uid owns it).  Run as anybody
else it cannot give a file away: the module under test is then told that its process is root,
and the account is the user of the tests.  Either way the reader is root and the file is the
account's, and the real functions decide.
"""
import os

from SRE import local_drain, params

#: the uid the account has where the tests are root (it need not exist)
ACCOUNT = 1100


class _Os:
    """The ``os`` module with some of its answers replaced, for one module under test: the
    rest of the process keeps the real one."""

    def __init__(self, **answers):
        self._answers = answers

    def __getattr__(self, name):
        if name in self._answers:
            return self._answers[name]
        return getattr(os, name)


def os_with(**answers) -> _Os:
    """What to set as the ``os`` of a module: ``monkeypatch.setattr(module, 'os',
    os_with(getuid=lambda: 0))``."""
    return _Os(**answers)


def of_the_account(monkeypatch, path) -> int:
    """Make *path* a file of the ``sre`` account read by root; the uid of the account.  To be
    called again after the file is written again."""
    if os.geteuid() == 0:
        monkeypatch.setattr(params, 'sre_uid', ACCOUNT)
        os.chown(path, ACCOUNT, ACCOUNT)
        return ACCOUNT
    account = os.geteuid()
    monkeypatch.setattr(params, 'sre_uid', account)
    monkeypatch.setattr(local_drain, 'os', os_with(geteuid=lambda: 0))
    return account


def host(monkeypatch, gives_root_up: bool):
    """The kind of host the tests run on: one where root is given up before the code of a lab
    (none of its engines needs root), or one that keeps root for an engine."""
    monkeypatch.setattr(params, 'host_gives_root_up', lambda hostname=None: gives_root_up)
