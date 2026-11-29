"""
The lab tree of the Open project dialog: the entries of `sre list --with-titles` in their order
(the display order of the CLI: a directory entry before its content, the sub-directories of a
directory first), the titles resolved against the language priority (the directories' too), the
children of a directory in the "title" mode reordered by label, the raw path rebuilt from the
segments; the README of the directory being browsed (`--with-readmes`), shown under the
tree by the dialog, built here on a fake `sre-wrapper`; the subtitle rows of the manual
order of a titles.json; and the languages of the labs, a second column of the tree that the
Languages button of the dialog shows and hides.  Offscreen Qt.
"""
import json
import os

import pytest

pytest.importorskip('PySide6')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication, QTreeWidget  # noqa: E402

from SRE import params  # noqa: E402
from sysreseval import settings  # noqa: E402
from sysreseval.open_project_dialog import (  # noqa: E402
    _populate_tree, _full_path, _is_leaf, _readme_of, _has_readme, OpenProjectDialog,
    ROLE_SEGMENT, ROLE_KIND, ROLE_README, KIND_SUBTITLE, DIALOG_SIZE, DIALOG_SIZE_WITH_README,
    COLUMN_LANGUAGES)

_app = QApplication.instance() or QApplication([])


def _entry(name, title=None, kind='lab', sort='name'):
    return {'name': name, 'title': title, 'kind': kind, 'sort': sort}


def _flatten(item):
    """``(label, segment, children)`` of every child of *item*, in order."""
    return [(child.text(0), child.data(0, ROLE_SEGMENT), _flatten(child))
            for child in (item.child(i) for i in range(item.childCount()))]


def _tree(entries, lang_priority=('en',)):
    widget = QTreeWidget()
    _populate_tree(widget, entries, list(lang_priority))
    return widget, _flatten(widget.invisibleRootItem())


class TestPopulateTree:
    def test_arrival_order_kept_in_name_mode(self):
        """The CLI gives the order: never sorted again (here a manual order)."""
        entries = [_entry('z', kind='dir'), _entry('z/b.py'), _entry('z/a.py'),
                   _entry('m.py'), _entry('a.py')]
        _, tree = _tree(entries)
        assert tree == [('z', 'z', [('b', 'b.py', []), ('a', 'a.py', [])]),
                        ('m', 'm.py', []), ('a', 'a.py', [])]

    def test_titles_resolved_by_priority_directories_too(self):
        entries = [_entry('s4', {'en': 'Semester 4', 'fr': 'Semestre 4'}, kind='dir'),
                   _entry('s4/x.py', {'en': 'X lab', 'fr': 'TP X'}), _entry('s4/y.py', 'Plain'),
                   _entry('s4/z.py')]
        _, tree = _tree(entries, ('fr', 'en'))
        assert tree == [('Semestre 4', 's4', [('TP X', 'x.py', []), ('Plain', 'y.py', []),
                                               ('z', 'z.py', [])])]
        _, tree = _tree(entries, ('de',))                      # unknown language: the first value
        assert tree[0][0] == 'Semester 4' and tree[0][2][0][0] == 'X lab'

    def test_title_mode_reorders_by_label_directories_first(self):
        entries = [_entry('tp10.py', 'TP 10', sort='title'),
                   _entry('s', {'en': 'Zone'}, kind='dir', sort='title'),
                   _entry('s/b.py', 'beta', sort='title'), _entry('s/a.py', 'Alpha', sort='title'),
                   _entry('tp2.py', 'TP 2', sort='title'), _entry('e.py', 'Étude', sort='title'),
                   _entry('a.py', 'arp', sort='title')]
        _, tree = _tree(entries)
        assert [label for label, _, _ in tree] == ['Zone', 'arp', 'Étude', 'TP 2', 'TP 10']
        assert [label for label, _, _ in tree[0][2]] == ['Alpha', 'beta']

    def test_the_mode_of_each_level_is_its_own(self):
        entries = [_entry('z', kind='dir'), _entry('z/b.py', 'Beta', sort='title'),
                   _entry('z/a.py', 'alpha', sort='title'), _entry('b.py'), _entry('a.py')]
        _, tree = _tree(entries)
        assert [segment for _, segment, _ in tree] == ['z', 'b.py', 'a.py']     # the root: arrival order
        assert [label for label, _, _ in tree[0][2]] == ['alpha', 'Beta']       # z: by label

    def test_entries_of_an_older_cli_without_kind(self):
        entries = [{'name': 'a/b/c.py', 'title': None}, {'name': 'a/d.py', 'title': {'en': 'D'}}]
        _, tree = _tree(entries)
        assert tree == [('a', 'a', [('b', 'b', [('c', 'c.py', [])]), ('D', 'd.py', [])])]

    def test_full_path_and_is_leaf(self):
        entries = [_entry('s4', {'en': 'Semester 4'}, kind='dir'), _entry('s4/tp_ssh', {'en': 'SSH'}),
                   _entry('s4/x.py')]
        widget, _ = _tree(entries)
        s4 = widget.topLevelItem(0)
        assert not _is_leaf(s4) and _full_path(s4) == 's4'
        tp_ssh = s4.child(0)
        assert _is_leaf(tp_ssh) and _full_path(tp_ssh) == 's4/tp_ssh'      # a directory lab is a leaf
        assert _is_leaf(s4.child(1)) and _full_path(s4.child(1)) == 's4/x.py'


def _dir(name, readme=None, title=None):
    entry = _entry(name, title, kind='dir')
    if readme is not None:
        entry['readme'] = readme
    return entry


#: A tree with READMEs: the top directory (two languages), s4 (README.md only), s4/r401 (a French
#: variant only), s5 without any.
README_ENTRIES = [
    _dir('', {'': '# Welcome\n\nPick your course.', 'fr': '# Bienvenue'}),
    _dir('s4', {'': '# Semester 4\n\n| Lab | Week |\n|---|---|\n| x | 12 |\n'}, {'en': 'Semester 4'}),
    _dir('s4/r401', {'fr': '# R4.01'}),
    _entry('s4/r401/c.py'),
    _entry('s4/x.py'),
    _dir('s5'),
    _entry('s5/y.py'),
    _entry('root.py'),
]
#: The same tree as a CLI without `--with-readmes` (or a lab directory without README) gives it.
PLAIN_ENTRIES = [{key: value for key, value in entry.items() if key != 'readme'}
                 for entry in README_ENTRIES if entry['name']]


class TestReadmeOfTheTree:
    """`_populate_tree` keeps the README of each directory, in the user's language, on its
    node, and the one of the top directory on the root item: the entry without name is no node."""

    def test_the_top_entry_is_no_node(self):
        widget, tree = _tree(README_ENTRIES)
        assert [segment for _, segment, _ in tree] == ['s4', 's5', 'root.py']
        assert _tree(PLAIN_ENTRIES)[1] == tree
        assert widget.invisibleRootItem().data(0, ROLE_README) == '# Welcome\n\nPick your course.'

    def test_readme_by_directory_and_language(self):
        widget, _ = _tree(README_ENTRIES, lang_priority=('fr', 'en'))
        s4, s5, root_lab = (widget.topLevelItem(i) for i in range(3))
        r401, x = s4.child(0), s4.child(1)
        assert _readme_of(widget, None) == '# Bienvenue'
        assert _readme_of(widget, s4).startswith('# Semester 4')        # README.md: no French variant
        assert _readme_of(widget, r401) == '# R4.01'
        assert _readme_of(widget, s5) == ''                             # never the one of an ancestor
        assert _readme_of(widget, x) == _readme_of(widget, s4)          # a lab: its directory
        assert _readme_of(widget, r401.child(0)) == '# R4.01'
        assert _readme_of(widget, root_lab) == '# Bienvenue'            # a lab at the top
        assert _readme_of(widget, s5.child(0)) == ''

    def test_has_readme(self):
        widget, _ = _tree(README_ENTRIES)
        assert _has_readme(widget.invisibleRootItem())
        assert _has_readme(widget.topLevelItem(0)) and not _has_readme(widget.topLevelItem(1))
        widget, _ = _tree(PLAIN_ENTRIES)
        assert not _has_readme(widget.invisibleRootItem())
        widget, _ = _tree([_dir('a'), _dir('a/b', {'': 'deep'}), _entry('a/b/c.py')])
        assert _has_readme(widget.invisibleRootItem())                  # only a sub-directory has one


@pytest.fixture
def dialog_of(tmp_path, monkeypatch):
    """Build the dialog on a fake `sre-wrapper` printing *entries*: ``(dialog, argv)``, *argv*
    the arguments the wrapper was run with.  The settings of the GUI are those of an account
    that never ran it, kept in a file of the test: the dialog reads one of them (the Languages
    button) and its button writes it."""
    monkeypatch.setattr(settings, '_CONFIG_FILE', tmp_path / 'config' / 'sysreseval')
    monkeypatch.setattr(settings, '_cfg', settings.configparser.ConfigParser())

    def make(entries, languages=('en',)):
        listing = tmp_path / 'list.json'
        listing.write_text(json.dumps(entries))
        log = tmp_path / 'argv'
        script = tmp_path / 'sre-wrapper'
        script.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{log}"\ncat "{listing}"\n')
        script.chmod(0o755)
        monkeypatch.setattr(params, 'sre_wrapper', str(script))
        monkeypatch.setattr(settings, 'get_language_priority', lambda: list(languages))
        dialog = OpenProjectDialog()
        return dialog, log.read_text().split()
    return make


def _shown(dialog) -> str:
    """The text of the README pane, ``None`` when the pane is hidden."""
    return None if dialog.readme_view.isHidden() else dialog.readme_view.toPlainText()


class TestReadmeInTheDialog:
    """The README of the directory being browsed under the tree: the top directory at first, a
    directory opened or selected, its parent once it is closed, the directory of a lab selected;
    the pane hidden when that directory has none."""

    def test_the_list_is_asked_with_the_readmes(self, dialog_of):
        _, argv = dialog_of(README_ENTRIES)
        assert argv == ['list', '--with-titles', '--with-readmes']

    def test_top_readme_at_first(self, dialog_of):
        dialog, _ = dialog_of(README_ENTRIES)
        assert _shown(dialog).startswith('Welcome') and 'Pick your course.' in _shown(dialog)
        assert (dialog.width(), dialog.height()) == DIALOG_SIZE_WITH_README
        assert not dialog.open_button.isEnabled()
        assert all(not dialog.tree.topLevelItem(i).isExpanded() for i in range(dialog.tree.topLevelItemCount()))

    def test_language_of_the_user(self, dialog_of):
        dialog, _ = dialog_of(README_ENTRIES, languages=('fr', 'en'))
        assert _shown(dialog) == 'Bienvenue'

    def test_directory_selected_then_lab(self, dialog_of):
        dialog, _ = dialog_of(README_ENTRIES)
        s4 = dialog.tree.topLevelItem(0)
        dialog.tree.setCurrentItem(s4)
        assert _shown(dialog).startswith('Semester 4') and 'Week' in _shown(dialog)     # the table too
        assert not dialog.open_button.isEnabled()
        dialog.tree.setCurrentItem(s4.child(1))                    # s4/x.py
        assert _shown(dialog).startswith('Semester 4') and dialog.open_button.isEnabled()
        dialog.tree.setCurrentItem(dialog.tree.topLevelItem(2))    # root.py: the top directory
        assert _shown(dialog).startswith('Welcome')

    def test_directory_opened_and_closed(self, dialog_of):
        """Opening a directory by its arrow shows its README without changing the selection;
        closing it shows the README of the directory holding it."""
        dialog, _ = dialog_of(README_ENTRIES)
        s4 = dialog.tree.topLevelItem(0)
        s4.setExpanded(True)
        assert _shown(dialog).startswith('Semester 4') and not dialog.tree.selectedItems()
        s4.child(0).setExpanded(True)                              # s4/r401: a French variant only
        assert _shown(dialog) == 'R4.01'
        s4.child(0).setExpanded(False)
        assert _shown(dialog).startswith('Semester 4')
        s4.setExpanded(False)
        assert _shown(dialog).startswith('Welcome')

    def test_directory_without_readme_hides_the_pane(self, dialog_of):
        dialog, _ = dialog_of(README_ENTRIES)
        s5 = dialog.tree.topLevelItem(1)
        dialog.tree.setCurrentItem(s5)
        assert _shown(dialog) is None
        dialog.tree.setCurrentItem(s5.child(0))
        assert _shown(dialog) is None and dialog.open_button.isEnabled()
        dialog.tree.setCurrentItem(dialog.tree.topLevelItem(0))
        assert _shown(dialog).startswith('Semester 4')

    def test_click_on_the_selected_item_comes_back_to_its_directory(self, dialog_of):
        dialog, _ = dialog_of(README_ENTRIES)
        s4, s5 = dialog.tree.topLevelItem(0), dialog.tree.topLevelItem(1)
        dialog.tree.setCurrentItem(s4.child(1))                    # s4/x.py selected
        s5.setExpanded(True)                                       # another directory opened by its arrow
        assert _shown(dialog) is None
        dialog.tree.itemClicked.emit(s4.child(1), 0)               # no selection change
        assert _shown(dialog).startswith('Semester 4')

    def test_scroll_kept_while_the_readme_stays(self, dialog_of):
        """Selecting another lab of the directory does not render its README again."""
        dialog, _ = dialog_of([_dir('s4', {'': '\n\n'.join(f'line {i}' for i in range(200))}),
                               _entry('s4/a.py'), _entry('s4/b.py')])
        s4 = dialog.tree.topLevelItem(0)
        dialog.tree.setCurrentItem(s4.child(0))
        revision = dialog.readme_view.document().revision()        # setHtml() would raise it
        dialog.tree.setCurrentItem(s4.child(1))
        s4.setExpanded(True)
        dialog.tree.itemClicked.emit(s4.child(1), 0)
        assert dialog.readme_view.document().revision() == revision
        assert 'line 199' in _shown(dialog)
        dialog.readme_view.setHtml('changed')                       # the check itself: a render is seen
        assert dialog.readme_view.document().revision() != revision

    def test_no_readme_anywhere(self, dialog_of):
        """A lab tree without README: the dialog of before, the pane never shown."""
        dialog, _ = dialog_of(PLAIN_ENTRIES)
        assert _shown(dialog) is None and (dialog.width(), dialog.height()) == DIALOG_SIZE
        s4 = dialog.tree.topLevelItem(0)
        s4.setExpanded(True)
        dialog.tree.setCurrentItem(s4)
        dialog.tree.setCurrentItem(s4.child(1))
        s4.setExpanded(False)
        assert _shown(dialog) is None

    def test_selection_and_accept_unchanged(self, dialog_of):
        dialog, _ = dialog_of(README_ENTRIES)
        s4 = dialog.tree.topLevelItem(0)
        dialog.tree.setCurrentItem(s4)
        dialog.accept()                                            # a directory is never opened
        assert dialog.selected_project is None
        dialog.tree.setCurrentItem(s4.child(0).child(0))
        dialog.accept()
        assert dialog.selected_project == 's4/r401/c.py'

    def test_list_failure_shows_no_pane(self, dialog_of, tmp_path, monkeypatch):
        script = tmp_path / 'failing'
        script.write_text('#!/bin/sh\necho "sre: nope" >&2\nexit 1\n')
        script.chmod(0o755)
        monkeypatch.setattr(params, 'sre_wrapper', str(script))
        dialog = OpenProjectDialog()
        assert 'nope' in dialog.status_label.text() and _shown(dialog) is None


def _manual(name, title=None, kind='lab', subtitle=None, readme=None):
    entry = _entry(name, title, kind=kind, sort='manual')
    if subtitle is not None:
        entry['subtitle'] = subtitle
    if readme is not None:
        entry['readme'] = readme
    return entry


#: A directory in the manual mode cut into groups by subtitles, as `sre list --with-titles`
#: gives it: the first entry of a group carries its subtitle; s4 has groups of its own, the
#: second one holding a sub-directory then a lab.
SUBTITLE_ENTRIES = [
    _manual('intro.py', 'Introduction'),
    _manual('s4', {'en': 'Semester 4'}, kind='dir', subtitle={'en': 'Second year', 'fr': 'Deuxième année'},
            readme={'': '# Semester 4'}),
    _manual('s4/dhcp.py', 'DHCP', subtitle='Addressing'),
    _manual('s4/dns.py', 'DNS'),
    _manual('s4/routing', kind='dir', subtitle={'en': 'Routing', 'fr': 'Routage'}),
    _manual('s4/routing/ospf.py', 'OSPF'),
    _manual('s4/rip.py', 'RIP'),
    _manual('ssh.py', 'SSH', subtitle='Tools'),
]


def _subtitle_rows(item):
    return [child for child in (item.child(i) for i in range(item.childCount()))
            if child.data(0, ROLE_KIND) == KIND_SUBTITLE]


class TestSubtitles:
    """A subtitle of the manual order of a titles.json is a row of the tree right before the
    first entry of its group: its text in the user's language, nothing to select or to open."""

    def test_rows_before_the_first_entry_of_each_group(self):
        _, tree = _tree(SUBTITLE_ENTRIES)
        assert tree == [
            ('Introduction', 'intro.py', []),
            ('Second year', None, []),
            ('Semester 4', 's4', [
                ('Addressing', None, []), ('DHCP', 'dhcp.py', []), ('DNS', 'dns.py', []),
                ('Routing', None, []), ('routing', 'routing', [('OSPF', 'ospf.py', [])]), ('RIP', 'rip.py', [])]),
            ('Tools', None, []),
            ('SSH', 'ssh.py', [])]

    def test_text_in_the_language_of_the_user(self):
        _, tree = _tree(SUBTITLE_ENTRIES, ('fr', 'en'))
        assert tree[1][0] == 'Deuxième année' and tree[2][2][3][0] == 'Routage'
        assert tree[3][0] == 'Tools' and tree[2][2][0][0] == 'Addressing'      # a plain string

    def test_a_row_is_no_entry(self):
        widget, _ = _tree(SUBTITLE_ENTRIES)
        root = widget.invisibleRootItem()
        rows = _subtitle_rows(root) + _subtitle_rows(widget.topLevelItem(2))
        assert [row.text(0) for row in rows] == ['Second year', 'Tools', 'Addressing', 'Routing']
        for row in rows:
            assert row.flags() == Qt.NoItemFlags                 # not selectable, not enabled
            assert row.font(0).bold() and not _is_leaf(row) and row.childCount() == 0
        s4 = widget.topLevelItem(2)
        assert not s4.font(0).bold() and s4.flags() & Qt.ItemIsSelectable
        # the paths are those of the entries: a row adds no segment
        assert _full_path(s4.child(1)) == 's4/dhcp.py'
        assert _full_path(s4.child(4).child(0)) == 's4/routing/ospf.py'

    @pytest.mark.parametrize('sort', ['name', 'title'])
    def test_ignored_outside_the_manual_mode(self, sort):
        entries = [dict(_entry('a.py', 'A', sort=sort), subtitle='One'),
                   dict(_entry('b.py', 'B', sort=sort), subtitle={'en': 'Two'})]
        _, tree = _tree(entries)
        assert tree == [('A', 'a.py', []), ('B', 'b.py', [])]

    @pytest.mark.parametrize('subtitle', [None, '', {}, {'en': ''}])
    def test_no_row_without_text(self, subtitle):
        _, tree = _tree([dict(_manual('a.py', 'A'), subtitle=subtitle)])
        assert tree == [('A', 'a.py', [])]

    def test_only_labs_are_opened(self, dialog_of):
        dialog, _ = dialog_of(SUBTITLE_ENTRIES)
        s4 = dialog.tree.topLevelItem(2)
        dialog.tree.setCurrentItem(dialog.tree.topLevelItem(1))        # the row "Second year"
        assert dialog.tree.selectedItems() == [] and not dialog.open_button.isEnabled()
        dialog.accept()
        assert dialog.selected_project is None
        dialog.tree.setCurrentItem(s4.child(5))
        assert dialog.open_button.isEnabled()
        dialog.accept()
        assert dialog.selected_project == 's4/rip.py'

    def test_the_arrow_keys_step_over_a_row(self, dialog_of):
        dialog, _ = dialog_of(SUBTITLE_ENTRIES)
        dialog.tree.setCurrentItem(dialog.tree.topLevelItem(0))
        QTest.keyClick(dialog.tree, Qt.Key_Down)
        assert dialog.tree.currentItem().text(0) == 'Semester 4'      # not the row "Second year"
        dialog.tree.currentItem().setExpanded(True)
        QTest.keyClick(dialog.tree, Qt.Key_Down)
        assert dialog.tree.currentItem().text(0) == 'DHCP'            # not the row "Addressing"
        QTest.keyClick(dialog.tree, Qt.Key_Up)
        assert dialog.tree.currentItem().text(0) == 'Semester 4'

    def test_the_readme_is_the_one_of_the_directory_of_the_row(self, dialog_of):
        dialog, _ = dialog_of(SUBTITLE_ENTRIES)
        s4 = dialog.tree.topLevelItem(2)
        assert _shown(dialog) is None                                   # the top directory has none
        s4.setExpanded(True)
        assert 'Semester 4' in _shown(dialog)
        dialog._on_clicked(s4.child(0), 0)                              # a click on "Addressing"
        assert 'Semester 4' in _shown(dialog)
        dialog._on_clicked(dialog.tree.topLevelItem(3), 0)              # on "Tools": the top directory
        assert _shown(dialog) is None


# --- the languages of the labs: `"languages": [code, ...]` of a lab entry -------------------------

def _lab(name, title, languages, sort='name'):
    return {**_entry(name, title, sort=sort), 'languages': languages}


LANGUAGE_ENTRIES = [
    _entry('s4', 'Semester 4', kind='dir'),
    _lab('s4/ospf.py', 'OSPF', ['fr', 'de', 'en']),
    _lab('s4/dns.py', 'DNS', ['en']),
    _entry('s4/old.py', 'Old lab'),                 # its titles.json tells no language for it
    _lab('ssh.py', 'SSH', ['fr', 'en']),
]


def _languages_of(item):
    """``(label, languages text)`` of every child of *item*, in order."""
    return [(child.text(0), child.text(COLUMN_LANGUAGES)) for child in (item.child(i) for i in range(item.childCount()))]


class TestLanguages:
    """The languages each lab exists in, its own first: the text of the second column of the lab
    items, which the Languages button of the dialog shows and hides; the button is remembered,
    and is not there when the list tells the languages of no lab."""

    def test_codes_in_the_second_column_of_the_labs(self):
        widget, tree = _tree(LANGUAGE_ENTRIES)
        root = widget.invisibleRootItem()
        assert _languages_of(root) == [('Semester 4', ''), ('SSH', 'fr en')]         # nothing on a directory
        assert _languages_of(widget.topLevelItem(0)) == [('OSPF', 'fr de en'), ('DNS', 'en'), ('Old lab', '')]
        # the first column is the tree of before
        assert tree == _tree([{key: value for key, value in entry.items() if key != 'languages'}
                              for entry in LANGUAGE_ENTRIES])[1]

    @pytest.mark.parametrize('languages', [None, 'fr', [], [7, None, ''], {'fr': 'en'}])
    def test_what_is_no_list_of_codes_shows_nothing(self, languages):
        widget, _ = _tree([_lab('a.py', 'A', languages)])
        assert _languages_of(widget.invisibleRootItem()) == [('A', '')]

    def test_the_languages_follow_their_lab_in_the_title_order(self):
        widget, _ = _tree([_lab('b.py', 'Zebra', ['fr'], sort='title'), _lab('a.py', 'Alpha', ['en', 'fr'], sort='title')])
        assert _languages_of(widget.invisibleRootItem()) == [('Alpha', 'en fr'), ('Zebra', 'fr')]

    def test_no_button_when_no_lab_tells_its_languages(self, dialog_of):
        dialog, _ = dialog_of(PLAIN_ENTRIES)
        assert dialog.languages_button.isHidden()
        assert dialog.tree.isColumnHidden(COLUMN_LANGUAGES)

    def test_hidden_at_first_shown_and_hidden_by_the_button(self, dialog_of):
        dialog, _ = dialog_of(LANGUAGE_ENTRIES)
        button = dialog.languages_button
        assert not button.isHidden() and button.text() == 'Languages' and button.toolTip()
        assert button.isCheckable() and not button.isChecked()
        assert dialog.tree.isColumnHidden(COLUMN_LANGUAGES)
        button.click()
        assert button.isChecked() and not dialog.tree.isColumnHidden(COLUMN_LANGUAGES)
        assert settings.get_show_lab_languages() is True
        button.click()
        assert not button.isChecked() and dialog.tree.isColumnHidden(COLUMN_LANGUAGES)
        assert settings.get_show_lab_languages() is False

    def test_remembered_at_the_next_opening(self, dialog_of):
        dialog, _ = dialog_of(LANGUAGE_ENTRIES)
        dialog.languages_button.click()
        assert 'show_languages = true' in settings._CONFIG_FILE.read_text()
        again, _ = dialog_of(LANGUAGE_ENTRIES)
        assert again.languages_button.isChecked() and not again.tree.isColumnHidden(COLUMN_LANGUAGES)
        # a list that tells no language: no button, no column, and the choice is kept
        plain, _ = dialog_of(PLAIN_ENTRIES)
        assert plain.languages_button.isHidden() and plain.tree.isColumnHidden(COLUMN_LANGUAGES)
        assert settings.get_show_lab_languages() is True

    def test_opening_the_dialog_writes_no_setting(self, dialog_of):
        dialog_of(LANGUAGE_ENTRIES)
        assert not settings._CONFIG_FILE.exists()

    def test_a_setting_that_is_no_boolean_is_read_as_hidden(self, dialog_of):
        settings._cfg['labs'] = {'show_languages': 'perhaps'}
        dialog, _ = dialog_of(LANGUAGE_ENTRIES)
        assert not dialog.languages_button.isChecked() and dialog.tree.isColumnHidden(COLUMN_LANGUAGES)

    def test_the_column_holds_its_widest_text(self, dialog_of):
        dialog, _ = dialog_of(LANGUAGE_ENTRIES)
        dialog.languages_button.click()
        assert dialog.tree.columnCount() == 2 and dialog.tree.isHeaderHidden()
        assert dialog.tree.columnWidth(COLUMN_LANGUAGES) > dialog.tree.fontMetrics().horizontalAdvance('fr de en')

    def test_enter_still_opens_the_selected_lab(self, dialog_of):
        """The button is never the default one of the dialog, and a lab is opened as before with
        the column shown."""
        dialog, _ = dialog_of(LANGUAGE_ENTRIES)
        dialog.languages_button.click()
        assert not dialog.languages_button.autoDefault() and not dialog.languages_button.isDefault()
        s4 = dialog.tree.topLevelItem(0)
        dialog.tree.setCurrentItem(s4.child(0))
        assert dialog.open_button.isEnabled()
        dialog.accept()
        assert dialog.selected_project == 's4/ospf.py'
