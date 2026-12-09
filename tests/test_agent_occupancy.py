"""Tests of sreweb.agent.occupancy: local sessions through a fake loginctl / who."""
import subprocess

import pytest

from sreweb.agent import occupancy as O


class FakeRun:
    """A fake subprocess.run answering the loginctl / who calls from a table."""

    def __init__(self, answers: dict, failing=()):
        self.answers = answers
        self.failing = set(failing)
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        key = ' '.join(argv[:3]) if argv[0] == 'loginctl' and argv[1] == 'show-session' else argv[0] if argv[0] == 'who' \
            else ' '.join(argv[:2])
        if argv[0] in self.failing:
            raise OSError('not installed')
        if key not in self.answers:
            return subprocess.CompletedProcess(argv, 1, '', 'no such')
        return subprocess.CompletedProcess(argv, 0, self.answers[key], '')


LIST = "     2 1000 alice seat0 tty2\n     5 1001 bob\n     7 0 root\n"
SESSIONS = {
    'loginctl list-sessions': LIST,
    'loginctl show-session 2': "Name=alice\nSeat=seat0\nTTY=tty2\nClass=user\nRemote=no\nUser=1000\n",
    'loginctl show-session 5': "Name=bob\nSeat=\nTTY=pts/0\nClass=user\nRemote=yes\nUser=1001\n",   # ssh: not local
    'loginctl show-session 7': "Name=root\nSeat=seat0\nTTY=tty1\nClass=user\nRemote=no\nUser=0\n",   # system user
}


def test_loginctl_sessions():
    run = FakeRun(SESSIONS)
    assert O.loginctl_sessions(run) == ['alice']
    assert O.local_sessions(run) == ['alice']


def test_loginctl_absent_falls_back_to_who():
    run = FakeRun({'who': "carol    tty2         2026-10-21 10:00 (:0)\ndave     pts/1        2026-10-21 10:05 (10.0.0.9)\n"},
                  failing={'loginctl'})
    assert O.loginctl_sessions(run) is None
    assert O.local_sessions(run) == ['carol']


def test_who_forms():
    run = FakeRun({'who': "erin     :0           2026-10-21 09:00 (:0)\nfrank    pts/0        2026-10-21 09:00 (:0)\n"
                          "grace    pts/2        2026-10-21 09:00 (host.example)\n"})
    assert O.who_sessions(run) == ['erin', 'frank']


def test_occupancy_modes():
    run = FakeRun(SESSIONS)
    assert O.occupancy('both', 2, run) == (True, ['session:alice', 'projects:2'])
    assert O.occupancy('sessions', 2, run) == (True, ['session:alice'])
    assert O.occupancy('projects', 0, run) == (False, [])
    assert O.occupancy('projects', 1, run) == (True, ['projects:1'])
    assert O.occupancy('never', 3, run) == (False, [])
    assert O.occupancy('both', 0, FakeRun({'loginctl list-sessions': ''}, failing={'who'})) == (False, [])


# -- session_users: who has a login session, for the close of the local projects of a user who
# -- logged out (locallogout.py): local or remote, and an answer that fails is never "nobody"

class Logind:
    """A fake logind for ``session_users``.  *worlds*: what the host looks like at each
    ``list-sessions`` in turn (the last one again afterwards), ``{id: properties}`` with
    ``None`` for a session that is listed and cannot be shown.  *error*: raised by every call;
    *list_status*: the exit status of ``list-sessions``.  ``who`` is never to be called."""

    def __init__(self, *worlds, error=None, list_status=0):
        self.worlds = list(worlds)
        self.error = error
        self.list_status = list_status
        self.listings = 0
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        assert argv[0] == 'loginctl', argv
        assert kw.get('timeout'), "a logind that does not answer must not hold the agent"
        if self.error is not None:
            raise self.error
        if argv[1] == 'list-sessions':
            assert argv == ['loginctl', 'list-sessions', '--no-legend']
            self.listings += 1
            world = self.worlds[min(self.listings, len(self.worlds)) - 1]
            listing = ''.join(f"{sid:>6} 1000 somebody seat0 tty2\n" for sid in world)
            return subprocess.CompletedProcess(argv, self.list_status, listing, '')
        assert argv[:2] == ['loginctl', 'show-session'] and argv[3:] == ['-p', 'Name', '-p', 'User', '-p', 'Class',
                                                                         '-p', 'State']
        props = self.worlds[min(self.listings, len(self.worlds)) - 1].get(argv[2])
        if props is None:
            return subprocess.CompletedProcess(argv, 1, '', 'Failed to get session: No session known')
        return subprocess.CompletedProcess(argv, 0, ''.join(f"{k}={v}\n" for k, v in props.items()), '')


def session(name, uid, cls='user', state='active'):
    return {'Name': name, 'User': str(uid), 'Class': cls, 'State': state}


def test_session_users_local_and_remote():
    """A desktop, an ssh login, root on a console: each is somebody at the machine (the caller
    decides which accounts matter)."""
    run = Logind({'2': session('alice', 1000), '5': session('bob', 1001, state='online'),
                  '7': session('root', 0)})
    assert O.session_users(run) == ({1000, 1001, 0}, {'alice', 'bob', 'root'})


def test_session_users_states():
    """``closing``: the user logged out and processes of the session are left (the default
    ``KillUserProcesses=no``): gone.  ``opening``: logging in: there."""
    run = Logind({'2': session('alice', 1000, state='closing'), '3': session('bob', 1001, state='opening'),
                  '4': session('carol', 1002, state='online'), '5': session('dave', 1003, state='active')})
    assert O.session_users(run) == ({1001, 1002, 1003}, {'bob', 'carol', 'dave'})


def test_session_users_classes():
    """The greeter and the lock screen of the display manager and the session of a user's
    service manager are nobody; any other class counts, one unknown here included."""
    for cls in O.NO_USER_CLASSES:
        assert O.session_users(Logind({'9': session('alice', 1000, cls=cls)})) == (set(), set()), cls
    assert O.NO_USER_CLASSES == ('greeter', 'lock-screen', 'manager', 'manager-early')
    for cls in ('user', 'user-early', 'user-incomplete', 'background', 'something-newer', ''):
        assert O.session_users(Logind({'9': session('alice', 1000, cls=cls)})) == ({1000}, {'alice'}), cls
    # a user whose only session is their service manager (enable-linger) is not at the machine
    run = Logind({'1': session('alice', 1000, cls='manager'), '2': session('lightdm', 110, cls='greeter'),
                  '3': session('bob', 1001)})
    assert O.session_users(run) == ({1001}, {'bob'})


def test_session_users_nobody_is_an_answer():
    assert O.session_users(Logind({})) == (set(), set())


@pytest.mark.parametrize('run', [
    Logind({}, error=OSError('not installed')),
    Logind({}, error=subprocess.TimeoutExpired('loginctl', 5)),
    Logind({'2': session('alice', 1000)}, list_status=1),
    Logind({'2': {'Name': 'alice', 'Class': 'user', 'State': 'active'}}),                    # no user
    Logind({'2': {'Name': 'alice', 'User': 'alice', 'Class': 'user', 'State': 'active'}}),   # not a uid
], ids=['no loginctl', 'timeout', 'list fails', 'no user', 'bad user'])
def test_session_users_unknown_is_never_nobody(run):
    """Whatever cannot be relied on is ``None``; and utmp is not asked instead (it knows
    neither every graphical session nor the closing state: the assert of the fake)."""
    assert O.session_users(run) is None


def test_session_users_a_session_gone_between_the_listing_and_its_reading():
    """Read again once: the session that ended is no longer listed."""
    run = Logind({'2': session('alice', 1000), '5': None}, {'2': session('alice', 1000)})
    assert O.session_users(run) == ({1000}, {'alice'}) and run.listings == 2
    # still listed and still not shown at the second reading: not known
    run = Logind({'2': session('alice', 1000), '5': None})
    assert O.session_users(run) is None and run.listings == 2
    # nothing of the first reading is kept: bob was there then, and is gone
    run = Logind({'3': session('bob', 1001), '5': None}, {'2': session('alice', 1000)})
    assert O.session_users(run) == ({1000}, {'alice'})

