import json
import subprocess

from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QTreeWidget, QTreeWidgetItem,
    QPushButton, QLabel, QMessageBox, QSplitter, QTextBrowser, QHeaderView
)
from PySide6.QtGui import Qt, QGuiApplication, QPalette

from SRE import params
from SRE.common import TranslatedText, order_tree_entries, resolve_readme
from SRE.instructor_text import markdown_to_html
from sysreseval import settings, util

#: The roles of the items of the tree: the raw segment of the path (rebuilt from it for
#: ``sre start``), the kind of the entry (dir / lab), its arrival index, on a parent the sort
#: mode its children are placed by, on a directory (the invisible root item for the top of
#: the lab directory) the markdown of its README in the user's language, ``''`` without one,
#: and on a lab ``True`` when this user starts it from the web site only (it is not opened here).
ROLE_SEGMENT = Qt.UserRole
ROLE_KIND = Qt.UserRole + 1
ROLE_INDEX = Qt.UserRole + 2
ROLE_CHILD_SORT = Qt.UserRole + 3
ROLE_README = Qt.UserRole + 4
ROLE_WEB_ONLY = Qt.UserRole + 5

#: ``ROLE_KIND`` of a subtitle row (a subtitle of the manual order of a ``titles.json``): no
#: entry of the lab list, a row of text heading the entries that follow it in their directory.
KIND_SUBTITLE = "subtitle"

# The columns of the details of a lab, right of the tree: texts of the lab items alone, hidden
# unless the Details button is on.  The languages the lab exists in (its codes, the lab's own
# language first), then a word on a lab whose projects can be saved and restored.
# (Plain comments: lupdate copies a "#:" comment into the catalogs, as a note to translators.)
COLUMN_LANGUAGES = 1
COLUMN_SAVE_RESTORE = 2
DETAIL_COLUMNS = (COLUMN_LANGUAGES, COLUMN_SAVE_RESTORE)
# What separates two language codes, and the room left around the widest text of a column.
LANGUAGES_SEPARATOR = " "
DETAILS_MARGIN = 16

#: The size of the dialog: the one it always had, and the one it opens with when a directory
#: of the tree has a README to show under the tree.
DIALOG_SIZE = (500, 500)
DIALOG_SIZE_WITH_README = (640, 720)


def _populate_tree(root: QTreeWidgetItem | QTreeWidget, entries: list[dict], lang_priority: list,
                   save_restore_text: str = '', save_restore_tip: str = '',
                   web_only_label: str = '', web_only_tip: str = ''):
    """Build the lab tree from the entries of ``sre list --with-titles``, in their order, the
    display order of the CLI (a directory entry right before its content, the sub-directories of
    a directory before its labs, each group in the ``name`` or ``manual`` order of its
    ``titles.json``): ``{"name": "a/b/c.py", "title": dict|str|None, "kind": "dir"|"lab",
    "sort": mode}``.

    A ``dir`` entry labels its node with the title resolved against *lang_priority*, else the
    raw segment; a ``lab`` entry (or an entry without kind, the output of an older CLI, whose
    directories are then created on the fly) is a leaf labelled with its title, else the segment
    without ``.py``. The children of a directory whose mode is ``title`` are reordered by label
    afterwards (``order_tree_entries``, sub-directories first); the other modes keep the order
    of the CLI. The raw segment is kept in ``ROLE_SEGMENT`` so the full path can be
    reconstructed for ``sre start``.

    With ``--with-readmes`` a ``dir`` entry may carry ``"readme": {"": markdown, lang: markdown}``:
    the text of the user's language (``resolve_readme``) is kept in ``ROLE_README`` of its node.
    The entry without name is the top of the lab directory: no node, its README goes on the
    root item.

    An entry of the ``manual`` mode may carry ``"subtitle": dict|str``, the subtitle its
    ``titles.json`` writes before the group it is the first entry of: a row of that text
    (``KIND_SUBTITLE``) comes right before its node, among the children of its directory.  The
    sub-directories and the labs of such a directory may alternate: the order of the CLI is
    kept as it is.

    A ``lab`` entry may carry ``"languages": [code, ...]``, the languages the lab exists in,
    its own first (the ``titles.json`` of its directory tells them): the codes are the text of
    the second column of its item (``COLUMN_LANGUAGES``), in the colour of a secondary text.

    A ``lab`` entry may carry ``"save_restore": true``: the projects of the lab can be saved
    and restored (its ``titles.json`` says so).  *save_restore_text*, the word of the dialog
    for it, is then the text of the third column of its item (``COLUMN_SAVE_RESTORE``), in
    the same colour, with *save_restore_tip* as its tooltip; without that word nothing is set.

    A ``lab`` entry may carry ``"disable_local_run": true``: this user starts the lab from the
    web site only (its ``titles.json`` says so, and ``sre list`` gives the key to a student at
    the host alone).  Its item stays in the tree, where it cannot be opened (``_web_only``):
    greyed, not selectable, labelled *web_only_label* (a text with ``{title}``, the label of
    the lab) with *web_only_tip* as its tooltip; without those texts the label is unchanged.
    """
    root_item = root.invisibleRootItem() if isinstance(root, QTreeWidget) else root
    muted = QGuiApplication.palette().brush(QPalette.Active, QPalette.PlaceholderText)

    def resolved(title) -> str:
        return TranslatedText.from_value(title).resolve_priority(lang_priority) if title else ''

    def readme(entry) -> str:
        return resolve_readme(entry.get(params.lab_list_readme_key), lang_priority)

    def add_subtitle(parent, entry):
        if entry.get(params.lab_list_sort_key) != params.titles_sort_manual:
            return
        text = resolved(entry.get(params.lab_list_subtitle_key))
        if text:
            parent.addChild(_subtitle_item(text, parent.childCount()))

    def find_or_create(parent, segment, label, kind):
        for i in range(parent.childCount()):
            item = parent.child(i)
            if item.data(0, ROLE_SEGMENT) == segment:
                return item
        child = QTreeWidgetItem([label])
        child.setData(0, ROLE_SEGMENT, segment)
        child.setData(0, ROLE_KIND, kind)
        child.setData(0, ROLE_INDEX, parent.childCount())
        parent.addChild(child)
        return child

    for entry in entries:
        if not entry["name"]:
            root_item.setData(0, ROLE_README, readme(entry))
            continue
        parts = entry["name"].split("/")
        kind = entry.get(params.lab_list_kind_key) or params.lab_list_kind_lab
        node = root_item
        for i, segment in enumerate(parts):
            if i < len(parts) - 1:
                node = find_or_create(node, segment, segment, params.lab_list_kind_dir)
                continue
            node.setData(0, ROLE_CHILD_SORT, entry.get(params.lab_list_sort_key))
            add_subtitle(node, entry)
            if kind == params.lab_list_kind_dir:
                item = find_or_create(node, segment, segment, params.lab_list_kind_dir)
                item.setText(0, resolved(entry.get("title")) or segment)
                item.setData(0, ROLE_README, readme(entry))
            else:
                label = resolved(entry.get("title")) or segment.removesuffix('.py')
                item = find_or_create(node, segment, label, params.lab_list_kind_lab)
                codes = _language_codes(entry.get(params.lab_list_languages_key))
                if codes:
                    item.setText(COLUMN_LANGUAGES, LANGUAGES_SEPARATOR.join(codes))
                    item.setForeground(COLUMN_LANGUAGES, muted)
                if save_restore_text and entry.get(params.lab_list_save_restore_key) is True:
                    item.setText(COLUMN_SAVE_RESTORE, save_restore_text)
                    item.setForeground(COLUMN_SAVE_RESTORE, muted)
                    item.setToolTip(COLUMN_SAVE_RESTORE, save_restore_tip)
                if entry.get(params.lab_list_disable_local_run_key) is True:
                    _web_only(item, web_only_label.format(title=label) if web_only_label else '', web_only_tip)
    _reorder(root_item)


def _language_codes(value) -> list:
    """The languages of a lab entry as they are shown: the texts of its list, in their order;
    nothing for an entry that tells none (an older CLI, a ``titles.json`` without them)."""
    return [code for code in value if isinstance(code, str) and code] if isinstance(value, list) else []


def _column_texts(item: QTreeWidgetItem, column: int) -> list:
    """The texts of the detail column *column* of *item* and of every item below it."""
    texts = [item.text(column)] if item.text(column) else []
    for i in range(item.childCount()):
        texts.extend(_column_texts(item.child(i), column))
    return texts


def _subtitle_item(text: str, index: int) -> QTreeWidgetItem:
    """The row of a subtitle: its text in bold, no path segment, and no item flag: it cannot be
    selected and the arrow keys step over it.  Its colour is set by hand, to the one of the
    text of the tree: a row without flag is drawn greyed, as a disabled one."""
    item = QTreeWidgetItem([text])
    item.setData(0, ROLE_KIND, KIND_SUBTITLE)
    item.setData(0, ROLE_INDEX, index)
    item.setFlags(Qt.NoItemFlags)
    font = item.font(0)
    font.setBold(True)
    item.setFont(0, font)
    item.setForeground(0, QGuiApplication.palette().brush(QPalette.Active, QPalette.Text))
    return item


def _web_only(item: QTreeWidgetItem, label: str = '', tip: str = ''):
    """Make the item of a lab one that is not opened here (a lab this user starts from the web
    site only): no item flag, so it is drawn greyed, cannot be selected and the arrow keys
    step over it; *label* in place of its text and *tip* as its tooltip, when given."""
    item.setData(0, ROLE_WEB_ONLY, True)
    item.setFlags(Qt.NoItemFlags)
    if label:
        item.setText(0, label)
    if tip:
        item.setToolTip(0, tip)


def _reorder(item: QTreeWidgetItem):
    """Reorder the children of *item* by label when their mode is ``title`` (sub-directories
    first, then the labs), then those of every sub-directory."""
    if item.data(0, ROLE_CHILD_SORT) == params.titles_sort_title:
        children = item.takeChildren()
        ordered = order_tree_entries(
            [{"item": child, "kind": child.data(0, ROLE_KIND), "name": child.data(0, ROLE_SEGMENT),
              "label": child.text(0), "index": child.data(0, ROLE_INDEX)} for child in children],
            params.titles_sort_title)
        item.addChildren([child["item"] for child in ordered])
    for i in range(item.childCount()):
        _reorder(item.child(i))


def _full_path(item: QTreeWidgetItem) -> str:
    """Reconstruct the full slash-separated path from a tree item."""
    parts = []
    while item is not None:
        parts.append(item.data(0, ROLE_SEGMENT) or item.text(0))
        item = item.parent()
    return "/".join(reversed(parts))


def _is_leaf(item: QTreeWidgetItem) -> bool:
    """A lab (a file, or a directory holding srelab.py), never a directory of the tree."""
    return item.data(0, ROLE_KIND) == params.lab_list_kind_lab


def _can_open(item: QTreeWidgetItem) -> bool:
    """A lab this user may start here: never a lab started from the web site only."""
    return _is_leaf(item) and not item.data(0, ROLE_WEB_ONLY)


def _readme_directory(item: QTreeWidgetItem | None) -> QTreeWidgetItem | None:
    """The directory a user is browsing when *item* is opened or selected: itself for a
    directory, the directory holding it for a lab (and for a subtitle row, should a click reach
    one); ``None`` is the top of the lab directory (no item, or a lab at the top)."""
    if item is None or item.data(0, ROLE_KIND) == params.lab_list_kind_dir:
        return item
    return item.parent()


def _readme_of(tree: QTreeWidget, item: QTreeWidgetItem | None) -> str:
    """The markdown of the README shown for *item* (``_readme_directory``): the one of that
    directory only, ``''`` when it has none (never the README of an ancestor)."""
    directory = _readme_directory(item)
    holder = directory if directory is not None else tree.invisibleRootItem()
    return holder.data(0, ROLE_README) or ''


def _has_readme(item: QTreeWidgetItem) -> bool:
    """*item* or a directory below it has a README."""
    return bool(item.data(0, ROLE_README)) or any(_has_readme(item.child(i)) for i in range(item.childCount()))


class OpenProjectDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(self.tr("Open project"))
        self.resize(*DIALOG_SIZE)
        self.selected_project = None
        self._readme_text = ''          # the markdown shown in readme_view ('' = the pane is hidden)
        self._readme_sized = False      # the pane was given its share of the splitter once
        self._detail_columns = []       # the detail columns a lab of the list has a text in

        layout = QVBoxLayout(self)

        self.status_label = QLabel(self.tr("Loading available projects…"))
        layout.addWidget(self.status_label)

        self.tree = QTreeWidget()
        self.tree.setColumnCount(max(DETAIL_COLUMNS) + 1)
        self.tree.setHeaderHidden(True)
        # the entries take the width the detail columns leave, each as wide as its widest text
        # (set once the list is loaded) and hidden until the Details button is on
        header = self.tree.header()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        for column in DETAIL_COLUMNS:
            header.setSectionResizeMode(column, QHeaderView.Fixed)
            self.tree.setColumnHidden(column, True)
        self.tree.itemSelectionChanged.connect(self._on_selection_changed)
        self.tree.itemDoubleClicked.connect(self._on_double_click)

        # the README of the directory being browsed, under the tree (as on the Open page of the
        # web front-end); hidden while that directory has none
        self.readme_view = QTextBrowser()
        self.readme_view.setOpenExternalLinks(True)
        util.style_content_document(self.readme_view)
        font = self.readme_view.document().defaultFont()
        font.setPointSize(settings.get_content_font_size())
        self.readme_view.document().setDefaultFont(font)
        self.readme_view.hide()

        self.splitter = QSplitter(Qt.Vertical)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.addWidget(self.tree)
        self.splitter.addWidget(self.readme_view)
        layout.addWidget(self.splitter)

        buttons = QHBoxLayout()
        self.open_button = QPushButton(self.tr("Open"))
        self.open_button.setEnabled(False)
        self.open_button.clicked.connect(self.accept)
        cancel_button = QPushButton(self.tr("Cancel"))
        cancel_button.clicked.connect(self.reject)
        # shows and hides the details of each lab (its languages, whether it can be saved);
        # hidden itself while the list tells no detail of any lab; never the default button:
        # Enter opens the selected lab
        self.details_button = QPushButton(self.tr("Details"))
        self.details_button.setToolTip(
            self.tr("Show or hide the details of each project: the languages it is available in "
                    "(its own language first), and whether it can be saved and restored"))
        self.details_button.setCheckable(True)
        self.details_button.setAutoDefault(False)
        self.details_button.hide()
        self.details_button.toggled.connect(self._show_details)
        self.details_button.clicked.connect(settings.set_show_lab_details)   # the user's own clicks
        buttons.addWidget(self.details_button)
        buttons.addStretch()
        buttons.addWidget(cancel_button)
        buttons.addWidget(self.open_button)
        layout.addLayout(buttons)

        self._load_projects()

    def _load_projects(self):
        try:
            cmd = [params.sre_wrapper, "list", "--with-titles", "--with-readmes"]
            util.log_wrapper_cmd(cmd)
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode != 0 or not result.stdout.strip():
                detail = result.stderr.strip() or self.tr("(no output)")
                self.status_label.setText(
                    self.tr("Error running 'sre list' (exit {code}): {detail}").format(
                        code=result.returncode, detail=detail
                    )
                )
                return
            entries = json.loads(result.stdout)
        except Exception as e:
            self.status_label.setText(self.tr("Error: {error}").format(error=e))
            return

        self.status_label.hide()
        _populate_tree(self.tree, entries, settings.get_language_priority(),
                       save_restore_text=self.tr("save"),
                       save_restore_tip=self.tr("This project can be saved, and restored later"),
                       web_only_label=self.tr("{title} (web site only)"),
                       web_only_tip=self.tr("This project can only be started from the web site"))
        self.tree.collapseAll()
        if _has_readme(self.tree.invisibleRootItem()):
            self.resize(*DIALOG_SIZE_WITH_README)
        metrics = self.tree.fontMetrics()
        for column in DETAIL_COLUMNS:
            texts = _column_texts(self.tree.invisibleRootItem(), column)
            if texts:
                self._detail_columns.append(column)
                self.tree.header().resizeSection(
                    column, max(metrics.horizontalAdvance(text) for text in texts) + DETAILS_MARGIN)
        if self._detail_columns:
            self.details_button.show()
            self.details_button.setChecked(settings.get_show_lab_details())
        # connected once the tree is built and closed: only what the user opens and closes counts
        self.tree.itemExpanded.connect(self._show_readme)
        self.tree.itemCollapsed.connect(self._on_collapsed)
        self.tree.itemClicked.connect(self._on_clicked)
        self._show_readme(None)

    def _show_details(self, shown: bool):
        """The Details button pressed or released: the columns of the details of the labs, those
        a lab of the list has a text in (a column without text stays hidden: it has no width
        of its own)."""
        for column in self._detail_columns:
            self.tree.setColumnHidden(column, not shown)

    def _show_readme(self, item):
        """Show the README of the directory browsed through *item* (a directory opened or
        selected, the directory of a lab selected, ``None`` = the top of the lab directory)
        under the tree, or hide the pane when that directory has none."""
        text = _readme_of(self.tree, item)
        if text == self._readme_text:
            return                      # the same text stays as it is, its scroll position too
        self._readme_text = text
        if text:
            self.readme_view.setHtml(markdown_to_html(text))
        self.readme_view.setVisible(bool(text))
        if text and not self._readme_sized:
            self._readme_sized = True
            total = sum(self.splitter.sizes()) or self.splitter.height()
            self.splitter.setSizes([total // 2, total - total // 2])

    def _on_collapsed(self, item):
        """A directory closed: the user is back in the directory holding it."""
        self._show_readme(item.parent())

    def _on_clicked(self, item, _column):
        """A click on the item already selected changes no selection: back to its directory
        after another one was opened by its arrow."""
        self._show_readme(item)

    def _on_selection_changed(self):
        items = self.tree.selectedItems()
        self.open_button.setEnabled(bool(items) and _can_open(items[0]))
        self._show_readme(items[0] if items else None)

    def _on_double_click(self, item, _column):
        if _can_open(item):
            self.accept()

    def accept(self):
        items = self.tree.selectedItems()
        if not items or not _can_open(items[0]):
            return
        self.selected_project = _full_path(items[0])
        super().accept()
