"""
The *Link state* column of the Networks tab of the GUI: one line per machine of the network with its
interface and the state of its link, followed by one `sre-wrapper links --follow --json` while the tab
is on the screen.  Offscreen Qt; the wrapper is a small program the tests write.
"""
import json
import os
import signal
import stat
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QTranslator  # noqa: E402
from PySide6.QtGui import QTextDocumentFragment  # noqa: E402
from PySide6.QtWidgets import QApplication, QTabWidget, QWidget  # noqa: E402

from SRE import params, theme_colors  # noqa: E402
from sysreseval import link_states_follower, theme  # noqa: E402
from sysreseval.view.switches_view import LINK_COLUMN, SwitchesView  # noqa: E402

_app = QApplication.instance() or QApplication([])

RUNNING = '20260101000000@@@test@@@user'
TRANSLATIONS = Path(__file__).parent.parent / 'translations'
LINUX_ONLY = pytest.mark.skipif(sys.platform != 'linux',
                                reason="ProjectWidget's sibling views load libc.so.6: Linux only")


def _machine(name, *networks, **fields):
    return {"name": name, "status": "running", "allow_connection": True, "hidden": False, "bridged": False, "ports": [],
            "interfaces": [{"network": network, "interface_name": f"eth{i}"} for i, network in enumerate(networks)],
            **fields}


MACHINES = [_machine('pc1', 'lan'), _machine('r1', 'lan', 'wan'), _machine('r2', 'wan', allow_connection=False)]
SWITCHES = [{"name": "lan", "mode": "hub", "allow_connection": True},
            {"name": "wan", "mode": "cable", "allow_connection": True}]
ALL_UP = {"pc1": {"eth0": "up"}, "r1": {"eth0": "up", "eth1": "up"}, "r2": {"eth0": "up"}}
CUT = {"pc1": {"eth0": "up"}, "r1": {"eth0": "up", "eth1": "down"}, "r2": {"eth0": "no-carrier"}}

# The pid of every program the follower started in a test that is over (read by the last class of the file).
_PROGRAMS: list[int] = []

# Notes its start (its pid and arguments) and its end in a file of its directory, prints the lines of
# `say` as they are added, ends when its standard input does, or at the word "quit" in `say`.
WRAPPER = '''#!{python} -IS
import os, select, sys
here = os.path.dirname(os.path.abspath(__file__))
def note(text):
    with open(os.path.join(here, 'journal'), 'a') as f:
        f.write(text + "\\n")
note(' '.join(['start'] + sys.argv[1:]))
said = 0
while True:
    with open(os.path.join(here, 'say')) as f:
        lines = f.read().splitlines()
    for line in lines[said:]:
        if line == 'quit':
            note('quit')
            sys.exit(1)
        print(line, flush=True)
    said = len(lines)
    if select.select([sys.stdin], [], [], 0.02)[0] and not os.read(0, 100):
        note('end')
        sys.exit(0)
'''


class Wrapper:
    def __init__(self, directory: Path):
        self.directory = directory
        self.path = directory / 'sre-wrapper'
        self.path.write_text(WRAPPER.format(python=sys.executable))
        self.path.chmod(self.path.stat().st_mode | stat.S_IXUSR)
        (directory / 'say').write_text('')
        self.pids: list[int] = []       # the programs the follower started in this test

    def wait_for_the_programs(self, seconds=10.0) -> list[int]:
        """Wait for the end of every program the follower started; the pids of those that went on, which are
        killed.  The follower leaves a command it closed to end by itself, and the next command of the GUI waits
        for it: in the test process nothing would, and a child left there is found by the tests of other files."""
        running = set(self.pids)

        def all_ended():
            for pid in sorted(running):
                try:
                    if os.waitpid(pid, os.WNOHANG)[0] == pid:
                        running.discard(pid)
                except ChildProcessError:       # the follower waited for it itself
                    running.discard(pid)
            return not running

        _wait(all_ended, seconds)
        for pid in sorted(running):
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        return sorted(running)

    def say(self, states):
        with open(self.directory / 'say', 'a') as f:
            f.write((states if isinstance(states, str) else json.dumps({"states": states})) + '\n')

    @property
    def journal(self) -> list[str]:
        try:
            return (self.directory / 'journal').read_text().splitlines()
        except FileNotFoundError:
            return []

    @property
    def starts(self) -> int:
        return sum(line.startswith('start') for line in self.journal)


@pytest.fixture
def wrapper(tmp_path, monkeypatch):
    fake = Wrapper(tmp_path)
    monkeypatch.setattr(params, 'sre_wrapper', str(fake.path))
    launch = link_states_follower.LinkStatesFollower._launch

    def launch_and_note(follower):
        launch(follower)
        if follower._command.process is not None:
            fake.pids.append(follower._command.process.pid)

    monkeypatch.setattr(link_states_follower.LinkStatesFollower, '_launch', launch_and_note)
    yield fake
    _PROGRAMS.extend(fake.pids)
    assert fake.wait_for_the_programs() == [], "a command of the follower went on after its test"


def _wait(condition, seconds=10.0):
    """Run the events of Qt until *condition*; whether it came."""
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            return False
        _app.processEvents()
        time.sleep(0.005)
    return True


def _cell(view, row) -> str:
    """The cell as the user reads it: one line per machine."""
    html = view.cellWidget(row, LINK_COLUMN).text().replace('</td><td', '</td><td> </td><td')
    words = QTextDocumentFragment.fromHtml(html).toPlainText().split('\n')
    return ' '.join(word for word in words if word.strip())


@pytest.fixture
def view(wrapper):
    view = SwitchesView(RUNNING, SWITCHES, machines=MACHINES, show_links=True)
    yield view
    view.stop_links()
    view.close()


class TestTheColumn:
    def test_the_last_one_of_four(self, view):
        assert [view.horizontalHeaderItem(column).text() for column in range(view.columnCount())] == [
            'Name', 'Type', 'Connection', 'Link state']

    def test_not_there_unless_asked(self, wrapper):
        view = SwitchesView(RUNNING, SWITCHES, machines=MACHINES)
        view.show()
        assert view.columnCount() == 3
        assert not _wait(lambda: wrapper.journal, 0.3), "nothing follows the links"
        view.stop_links()
        view.close()

    def test_one_line_per_machine_before_any_state(self, view):
        assert _cell(view, 0) == 'pc1 eth0 r1 eth0'
        assert _cell(view, 1) == 'r1 eth1 r2 eth0'

    def test_the_states(self, view):
        view._on_link_states(CUT)
        assert _cell(view, 0) == 'pc1 eth0 up r1 eth0 up'
        assert _cell(view, 1) == 'r1 eth1 down r2 eth0 no carrier'
        view._on_link_states({"pc1": None, "r1": {"eth0": "missing", "eth1": "up"}})
        assert _cell(view, 0) == 'pc1 eth0 r1 eth0 missing', "a machine that does not run has no state"
        assert _cell(view, 1) == 'r1 eth1 up r2 eth0', "nor has one closed to the student"

    def test_the_row_has_room_for_its_machines(self, view):
        view._on_link_states(CUT)
        for row in range(view.rowCount()):
            label = view.cellWidget(row, LINK_COLUMN)
            assert view.rowHeight(row) >= label.sizeHint().height() > 2 * label.fontMetrics().height()
            assert view.columnWidth(LINK_COLUMN) > label.sizeHint().width()

    @pytest.mark.parametrize('dark', [False, True])
    def test_the_colours_are_those_of_the_theme(self, view, monkeypatch, dark):
        monkeypatch.setattr(theme, 'is_dark', lambda: dark)
        view._on_link_states({"pc1": {"eth0": "up"}, "r1": {"eth0": "missing", "eth1": "no-carrier"},
                              "r2": {"eth0": "down"}})
        ok, meh, fail = (theme_colors.color(role, dark)
                         for role in (theme_colors.OK_BG, theme_colors.GRADE_MEH, theme_colors.FAIL_BG))
        lan, wan = view.cellWidget(0, LINK_COLUMN).text(), view.cellWidget(1, LINK_COLUMN).text()
        assert f'bgcolor="{ok}">up<' in lan and f'bgcolor="{fail}">missing<' in lan
        assert f'bgcolor="{meh}">no carrier<' in wan and f'bgcolor="{fail}">down<' in wan

    @pytest.mark.parametrize('lang, title, words', [
        ('fr', 'État des liens', 'r1 eth1 désactivée r2 eth0 pas de porteuse'),
        ('de', 'Link-Status', 'r1 eth1 deaktiviert r2 eth0 kein Träger')])
    def test_translated(self, view, lang, title, words):
        view._on_link_states(CUT)
        translator = QTranslator()
        assert translator.load(str(TRANSLATIONS / f'sysreseval_{lang}.qm'))
        _app.installTranslator(translator)
        try:
            _app.processEvents()
            assert view.horizontalHeaderItem(LINK_COLUMN).text() == title
            assert _cell(view, 1) == words
        finally:
            _app.removeTranslator(translator)
            _app.processEvents()

    def test_a_name_is_text(self, wrapper):
        view = SwitchesView(RUNNING, [{"name": "lan", "mode": "hub"}], machines=[_machine('<b>x', 'lan')],
                            show_links=True)
        assert '&lt;b&gt;x' in view.cellWidget(0, LINK_COLUMN).text()

    def test_info_json_written_again_keeps_the_states(self, view):
        view._on_link_states(CUT)
        view.update_data(SWITCHES[1:], MACHINES)
        assert view.rowCount() == 1 and _cell(view, 0) == 'r1 eth1 down r2 eth0 no carrier'


class TestWhileTheTabIsShown:
    def test_followed(self, view, wrapper):
        wrapper.say(ALL_UP)
        assert not _wait(lambda: wrapper.journal, 0.3), "nothing runs before the tab is shown"
        view.show()
        assert _wait(lambda: _cell(view, 1) == 'r1 eth1 up r2 eth0 up')
        assert wrapper.journal == [f'start links --follow --json {RUNNING}']
        wrapper.say(CUT)
        assert _wait(lambda: _cell(view, 1) == 'r1 eth1 down r2 eth0 no carrier')
        assert wrapper.starts == 1

    def test_goes_on_for_a_moment_then_ends(self, view, wrapper, monkeypatch):
        monkeypatch.setattr(link_states_follower, 'GRACE_MS', 400)
        wrapper.say(ALL_UP)
        view.show()
        assert _wait(lambda: _cell(view, 1) == 'r1 eth1 up r2 eth0 up')
        view.hide()
        view.show()     # back in time: the same command
        assert not _wait(lambda: 'end' in wrapper.journal, 0.8) and wrapper.starts == 1
        view.hide()
        assert _wait(lambda: 'end' in wrapper.journal), "its standard input was closed"
        assert _cell(view, 1) == 'r1 eth1 r2 eth0', "no state of before is shown as that of now"
        view.show()
        assert _wait(lambda: wrapper.starts == 2 and _cell(view, 1) == 'r1 eth1 up r2 eth0 up')

    def test_another_tab_hides_it(self, view, wrapper, monkeypatch):
        monkeypatch.setattr(link_states_follower, 'GRACE_MS', 50)
        tabs = QTabWidget()
        tabs.addTab(QWidget(), 'other')
        tabs.addTab(view, 'Networks')
        tabs.show()
        assert not _wait(lambda: wrapper.journal, 0.3)
        tabs.setCurrentIndex(1)
        assert _wait(lambda: wrapper.starts == 1)
        tabs.setCurrentIndex(0)
        assert _wait(lambda: 'end' in wrapper.journal)
        tabs.setCurrentIndex(1)
        assert _wait(lambda: wrapper.starts == 2)
        view.setParent(None)    # the fixture closes it

    def test_the_project_closed(self, view, wrapper):
        view.show()
        assert _wait(lambda: wrapper.starts == 1)
        view.stop_links()
        assert _wait(lambda: 'end' in wrapper.journal)

    def test_the_view_destroyed(self, wrapper):
        """A student cannot kill the command: the GUI must not wait for it, and it must end."""
        view = SwitchesView(RUNNING, SWITCHES, machines=MACHINES, show_links=True)
        view.show()
        assert _wait(lambda: wrapper.starts == 1)
        import shiboken6
        before = time.monotonic()
        shiboken6.delete(view)
        del view
        assert time.monotonic() - before < 1
        assert _wait(lambda: 'end' in wrapper.journal)

    def test_a_command_that_ends_is_run_again_later(self, view, wrapper, monkeypatch):
        monkeypatch.setattr(link_states_follower, 'RETRY_MS', 300)
        wrapper.say(ALL_UP)
        view.show()
        assert _wait(lambda: _cell(view, 1) == 'r1 eth1 up r2 eth0 up')
        wrapper.say('quit')
        assert _wait(lambda: _cell(view, 1) == 'r1 eth1 r2 eth0')
        assert wrapper.starts == 1
        (wrapper.directory / 'say').write_text('')
        wrapper.say(CUT)
        assert _wait(lambda: _cell(view, 1) == 'r1 eth1 down r2 eth0 no carrier')
        assert wrapper.starts == 2

    def test_a_refused_command_is_asked_less_and_less_often(self, view, wrapper, monkeypatch):
        monkeypatch.setattr(link_states_follower, 'RETRY_MS', 100)
        monkeypatch.setattr(link_states_follower, 'RETRY_MAX_MS', 400)
        wrapper.say('quit')
        view.show()
        retry = view._follower._retry
        waits = []
        for _ in range(4):
            assert _wait(retry.isActive)
            waits.append(retry.interval())
            assert _wait(lambda: not retry.isActive())
        assert waits == [100, 200, 400, 400]

    def test_without_the_program(self, view, monkeypatch):
        monkeypatch.setattr(params, 'sre_wrapper', '/nowhere/sre-wrapper')
        view.show()
        assert _wait(view._follower._retry.isActive)
        assert _cell(view, 1) == 'r1 eth1 r2 eth0'

    @pytest.mark.parametrize('line', ['not json', '[]', '{"other": 1}', '{"states": 3}'])
    def test_what_is_no_answer_is_ignored(self, view, wrapper, line):
        wrapper.say(line)
        view.show()
        assert _wait(lambda: wrapper.starts == 1)
        wrapper.say(ALL_UP)
        assert _wait(lambda: _cell(view, 1) == 'r1 eth1 up r2 eth0 up')


@LINUX_ONLY
class TestProjectWidget:
    @pytest.fixture
    def project(self, tmp_pub_dir, wrapper):
        from sysreseval.project_widget import ProjectWidget
        directory = Path(params.sre_projects_dir) / RUNNING
        directory.mkdir(parents=True)

        def make(**fields):
            (directory / params.info_json_name).write_text(json.dumps({
                "lab_name": "test", "machines": MACHINES, "switches": SWITCHES, "informations": "", "questions": [],
                **fields}))
            return ProjectWidget(directory)
        return make

    def test_shown(self, project):
        widget = project()
        view = widget._switches_view
        assert view.columnCount() == 4 and _cell(view, 1) == 'r1 eth1 r2 eth0'

    def test_not_in_a_lab_that_says_so(self, project):
        assert project(show_link_states=False)._switches_view.columnCount() == 3

    def test_but_in_its_debug_project(self, project):
        assert project(show_link_states=False, debug_project=True)._switches_view.columnCount() == 4

    def test_not_on_a_site_that_turned_it_off(self, project, monkeypatch):
        monkeypatch.setattr(params, 'link_states_interval', 0)
        assert project()._switches_view.columnCount() == 3

    def test_closing_the_project_ends_the_command(self, project, wrapper):
        widget = project()
        widget._tabs.setCurrentWidget(widget._switches_view)
        widget.show()
        assert _wait(lambda: wrapper.starts == 1)
        widget.kill_terminals()
        assert _wait(lambda: 'end' in wrapper.journal)


class TestNoChildIsLeft:
    """The tests of this file leave no child in the test process: the fixture `wrapper` waits for the programs of
    each test.  A test of another file that looks at the children of the process (tests/test_lab_part.py had one)
    then never finds a command of this one still ending."""

    def test_none_of_the_tests_before(self):
        for pid in _PROGRAMS:
            with pytest.raises(ChildProcessError):      # no longer a child to wait for
                os.waitpid(pid, os.WNOHANG)

    def test_a_command_the_follower_closed_is_waited_for(self, view, wrapper):
        view.show()
        assert _wait(lambda: wrapper.starts == 1)
        view.stop_links()
        assert wrapper.wait_for_the_programs() == [] and len(wrapper.pids) == 1
        with pytest.raises(ChildProcessError):
            os.waitpid(wrapper.pids[0], os.WNOHANG)
        assert wrapper.journal[-1] == 'end', "it ended by itself, its standard input closed"

    def test_a_command_that_goes_on_is_killed_and_named(self, view, wrapper):
        view.show()
        assert _wait(lambda: wrapper.starts == 1)
        assert wrapper.wait_for_the_programs(0.3) == wrapper.pids and len(wrapper.pids) == 1
        with pytest.raises(ChildProcessError):
            os.waitpid(wrapper.pids[0], os.WNOHANG)
        assert 'end' not in wrapper.journal
