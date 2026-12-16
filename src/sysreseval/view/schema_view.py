import base64
import random as _random
import re
import tempfile
from pathlib import Path

from graphviz import Graph
from PySide6.QtCore import QBuffer, QByteArray, QIODevice, Qt
from PySide6.QtGui import QPainter, QImage
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtSvgWidgets import QGraphicsSvgItem
from PySide6.QtWidgets import (
    QButtonGroup, QFrame, QGraphicsScene, QGraphicsView,
    QHBoxLayout, QLabel, QRadioButton, QSlider, QVBoxLayout, QWidget,
)

# HIDDEN_COLOR is re-exported: the red of the hidden machines of a debug project (Full Schema,
# Terminals tab) is defined with the graph in SRE.schema_graph
from SRE.schema_graph import HIDDEN_COLOR, SchemaMachine, SchemaTopology, build_graph, inline_icons  # noqa: F401
from sysreseval import settings, theme


def _svg_file_to_png_bytes(path: str) -> bytes | None:
    """The PNG of an SVG icon at its own size (64x64 when it declares none), drawn by
    QSvgRenderer; None when Qt cannot read the file."""
    renderer = QSvgRenderer(path)
    if not renderer.isValid():
        return None
    size = renderer.defaultSize()
    if size.isEmpty():
        size.setWidth(64)
        size.setHeight(64)
    img = QImage(size, QImage.Format_ARGB32)
    img.fill(0)
    painter = QPainter(img)
    renderer.render(painter)
    painter.end()
    buf = QBuffer()
    buf.open(QIODevice.WriteOnly)
    img.save(buf, "PNG")
    return bytes(buf.data())


def _svg_file_to_png_data_uri(path: str) -> str | None:
    """The PNG data URI of an SVG icon: QSvgRenderer cannot draw a nested SVG ``<image>``."""
    data = _svg_file_to_png_bytes(path)
    if data is None:
        return None
    return "data:image/png;base64," + base64.b64encode(data).decode()


# an underlined text of graphviz's SVG (the name of a network, SRE.schema_graph.network_label)
_UNDERLINED_TEXT_RE = re.compile(r'<text (?P<attrs>[^>]*\btext-decoration="underline"[^>]*)>(?P<body>[^<]*)</text>')
UNDERLINE_ID_PREFIX = "sre-underline-"
_TAGGED_TEXT_RE = re.compile(rf'<text id="{UNDERLINE_ID_PREFIX}(?P<n>\d+)" (?P<attrs>[^>]*)>[^<]*</text>')
UNDERLINE_OFFSET = 0.1     # how far under the baseline, in font sizes
UNDERLINE_WIDTH = 1 / 14   # the width of the line, in font sizes: 1 at the 14 of the labels


def _attribute(attrs: str, name: str) -> str | None:
    """The value of the attribute *name* among the attributes *attrs* of an SVG tag."""
    m = re.search(rf'(?<![\w-]){name}="([^"]*)"', attrs)
    return m.group(1) if m else None


def _underline_for_qt(svg: str) -> str:
    """*svg* with a line under each underlined text.  Graphviz writes the underline of a name as
    ``text-decoration="underline"``, which QSvgRenderer ignores (browsers and graphviz's own PDF
    draw it).  The line goes from the left to the right of the text as Qt draws it
    (``boundsOnElement``), ``UNDERLINE_OFFSET`` font sizes under its baseline, in the colour of the
    text, right after it in the same group (the coordinates of its ``x`` / ``y``)."""
    count = 0

    def tag(m):
        nonlocal count
        count += 1
        return f'<text id="{UNDERLINE_ID_PREFIX}{count}" {m.group("attrs")}>{m.group("body")}</text>'

    tagged = _UNDERLINED_TEXT_RE.sub(tag, svg)
    if not count:
        return svg
    renderer = QSvgRenderer(QByteArray(tagged.encode("utf-8")))
    if not renderer.isValid():
        return svg

    def line(m):
        bounds = renderer.boundsOnElement(f"{UNDERLINE_ID_PREFIX}{m.group('n')}")
        try:
            baseline = float(_attribute(m.group("attrs"), "y"))
            size = float(_attribute(m.group("attrs"), "font-size") or 14)
        except (TypeError, ValueError):
            return m.group(0)
        if bounds.isEmpty():
            return m.group(0)
        y = baseline + max(1.0, UNDERLINE_OFFSET * size)
        color = _attribute(m.group("attrs"), "fill") or "black"
        return (f'{m.group(0)}<line x1="{bounds.left():.2f}" y1="{y:.2f}" x2="{bounds.right():.2f}" y2="{y:.2f}" '
                f'stroke="{color}" stroke-width="{size * UNDERLINE_WIDTH:.2f}"/>')

    return _TAGGED_TEXT_RE.sub(line, tagged)


def _build_graph(
    machines: list,
    curved: bool = True,
    sep_pos: int = 3,
    use_icons: bool = True,
    reverse: bool = False,
    random_seed: int | None = None,
    network_colors: dict[str, str] = {},
    network_shapes: dict[str, str] = {},
    show_nat_network: bool = False,
    nat_network_name: str = '',
    nat_network_color: str = '',
    host_network_exploded: bool = False,
    host_network_edge_relative_length: float = 1.0,
    schema_splines: str = 'curved',
    schema_overlap: str = 'prism',
    cable_networks=(),
    include_hidden: bool = False,
    icon=None,
    fmt: str = "svg",
    dark: bool = False,
) -> Graph:
    """Build the graphviz graph of the topology from the machines list in info.json
    (``SRE.schema_graph.build_graph``).

    The hidden machines are left out unless ``include_hidden`` (the Full Schema of a debug
    project, whose info.json lists them): they, their links and the networks only they use are
    then drawn in ``HIDDEN_COLOR``.  ``icon`` maps the path of an SVG icon file to the file
    graphviz embeds (the PNG conversions of ``_build_pdf_from_machines``) and ``fmt`` is the
    output format of ``pipe()``; the DOT source depends on neither.  ``dark``: the drawing of the
    dark theme (no page, light lines and names; the tab only, never a PDF)."""
    topo = SchemaTopology(
        machines=[SchemaMachine.from_info(m) for m in machines],
        network_colors=network_colors,
        network_shapes=network_shapes,
        show_nat_network=show_nat_network,
        nat_network_name=nat_network_name,
        nat_network_color=nat_network_color,
        host_network_exploded=host_network_exploded,
        host_network_edge_relative_length=host_network_edge_relative_length,
        schema_splines=schema_splines,
        schema_overlap=schema_overlap,
        cable_networks=set(cable_networks),
    )
    return build_graph(topo, curved=curved, sep_pos=sep_pos, use_icons=use_icons, reverse=reverse,
                       random_seed=random_seed, include_hidden=include_hidden, icon=icon, fmt=fmt,
                       dark=dark)


def _build_svg_from_machines(
    machines: list,
    curved: bool = True,
    sep_pos: int = 3,
    use_icons: bool = True,
    reverse: bool = False,
    random_seed: int | None = None,
    network_colors: dict[str, str] = {},
    network_shapes: dict[str, str] = {},
    show_nat_network: bool = False,
    nat_network_name: str = '',
    nat_network_color: str = '',
    host_network_exploded: bool = False,
    host_network_edge_relative_length: float = 1.0,
    schema_splines: str = 'curved',
    schema_overlap: str = 'prism',
    cable_networks=(),
    include_hidden: bool = False,
    dark: bool = False,
) -> QByteArray:
    """Generate a network topology SVG from the machines list in info.json (see ``_build_graph``)."""
    g = _build_graph(
        machines,
        curved=curved,
        sep_pos=sep_pos,
        use_icons=use_icons,
        reverse=reverse,
        random_seed=random_seed,
        network_colors=network_colors,
        network_shapes=network_shapes,
        show_nat_network=show_nat_network,
        nat_network_name=nat_network_name,
        nat_network_color=nat_network_color,
        host_network_exploded=host_network_exploded,
        host_network_edge_relative_length=host_network_edge_relative_length,
        schema_splines=schema_splines,
        schema_overlap=schema_overlap,
        cable_networks=cable_networks,
        include_hidden=include_hidden,
        dark=dark,
    )
    svg_str = g.pipe(format="svg").decode("utf-8")
    if use_icons:
        svg_str = inline_icons(svg_str, _svg_file_to_png_data_uri)
    # the icons are data URIs by now: the renderer that measures the names reads no file
    return QByteArray(_underline_for_qt(svg_str).encode("utf-8"))


def _png_icon_file(svg_path: str, out_dir: str) -> str:
    """The PNG file of the SVG icon *svg_path*, written in *out_dir* (the SVG path itself when Qt
    cannot read the file)."""
    data = _svg_file_to_png_bytes(svg_path)
    if data is None:
        return svg_path
    out = Path(out_dir) / (Path(svg_path).stem + ".png")
    out.write_bytes(data)
    return str(out)


def _build_pdf_from_machines(machines: list, **kwargs) -> bytes:
    """The schema PDF of the machines list in info.json, rendered by graphviz (the keyword
    arguments of ``_build_graph``).

    Graphviz's PDF output embeds raster images only: the SVG icons are drawn by Qt into PNG files
    of a temporary directory (``sre export`` converts them with rsvg-convert for the same reason).
    They are drawn at their own size, 200 px wide: 200-400 dpi in the nodes, whose size is fixed
    by their ``width`` / ``height`` attributes."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        g = _build_graph(machines, icon=lambda svg_path: _png_icon_file(svg_path, tmp_dir), fmt="pdf",
                         **kwargs)
        return g.pipe(format="pdf")


def _vsep() -> QFrame:
    f = QFrame()
    f.setFrameShape(QFrame.VLine)
    f.setFrameShadow(QFrame.Sunken)
    return f


class _SchemaGraphicsView(QGraphicsView):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setRenderHint(QPainter.Antialiasing, True)
        self.setDragMode(QGraphicsView.ScrollHandDrag)
        self._renderer = QSvgRenderer(self)
        self._svg_item = QGraphicsSvgItem()
        self._svg_item.setSharedRenderer(self._renderer)
        scene = QGraphicsScene(self)
        scene.addItem(self._svg_item)
        self.setScene(scene)

    def load_svg(self, data: QByteArray):
        if not data.isEmpty():
            self._renderer.load(data)
            self._svg_item.setSharedRenderer(self._renderer)

    def wheelEvent(self, event):
        factor = 1.25 if event.angleDelta().y() > 0 else 0.8
        self.scale(factor, factor)


class SchemaView(QWidget):
    def __init__(self, machines: list, network_colors: dict = {},
                 network_shapes: dict = {},
                 show_nat_network: bool = False, nat_network_name: str = '',
                 nat_network_color: str = '',
                 host_network_exploded: bool = False,
                 host_network_edge_relative_length: float = 1.0,
                 schema_splines: str = 'curved', schema_overlap: str = 'prism',
                 cable_networks=(), include_hidden: bool = False, parent=None):
        super().__init__(parent)

        self._machines = machines
        self._include_hidden = include_hidden  # the Full Schema of a debug project
        self._network_colors = network_colors
        self._network_shapes = network_shapes
        self._show_nat_network = show_nat_network
        self._nat_network_name = nat_network_name
        self._nat_network_color = nat_network_color
        self._host_network_exploded = host_network_exploded
        self._host_network_edge_relative_length = host_network_edge_relative_length
        self._schema_splines = schema_splines
        self._schema_overlap = schema_overlap
        self._cable_networks = cable_networks    # the cables and cable-hubs: a line between two machines
        self._curved = settings.get_schema_curved()
        self._sep_pos = settings.get_schema_sep()
        self._use_icons = settings.get_schema_use_icons()
        self._reverse = False
        self._random_seed: int | None = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # ── Control bar ──────────────────────────────────────────────────────
        ctrl_bar = QWidget()
        ctrl_bar.setFixedHeight(38)
        ctrl = QHBoxLayout(ctrl_bar)
        ctrl.setContentsMargins(8, 4, 8, 4)
        ctrl.setSpacing(8)

        # Straight / curved lines
        ctrl.addWidget(QLabel(self.tr("Lines:")))
        self._btn_straight = QRadioButton(self.tr("Straight"))
        self._btn_curved = QRadioButton(self.tr("Curved"))
        (self._btn_curved if self._curved else self._btn_straight).setChecked(True)
        _line_grp = QButtonGroup(self)
        _line_grp.addButton(self._btn_straight)
        _line_grp.addButton(self._btn_curved)
        ctrl.addWidget(self._btn_straight)
        ctrl.addWidget(self._btn_curved)
        self._btn_straight.toggled.connect(self._on_line_type_changed)

        ctrl.addWidget(_vsep())

        # Compact ←→ Spread (sep)
        ctrl.addWidget(QLabel(self.tr("Compact")))
        self._sep_slider = _make_slider()
        self._sep_slider.setValue(self._sep_pos)
        ctrl.addWidget(self._sep_slider)
        ctrl.addWidget(QLabel(self.tr("Spread")))
        self._sep_slider.valueChanged.connect(self._on_sep_changed)

        ctrl.addWidget(_vsep())

        # Node insertion order
        ctrl.addWidget(QLabel(self.tr("Order:")))
        self._btn_forward = QRadioButton(self.tr("→"))
        self._btn_reverse = QRadioButton(self.tr("←"))
        self._btn_random  = QRadioButton(self.tr("random"))
        self._btn_forward.setChecked(True)
        _order_grp = QButtonGroup(self)
        _order_grp.addButton(self._btn_forward)
        _order_grp.addButton(self._btn_reverse)
        _order_grp.addButton(self._btn_random)
        ctrl.addWidget(self._btn_forward)
        ctrl.addWidget(self._btn_reverse)
        ctrl.addWidget(self._btn_random)
        # Use clicked (not toggled) so re-clicking "random" draws a new permutation
        self._btn_forward.clicked.connect(self._on_order_forward)
        self._btn_reverse.clicked.connect(self._on_order_reverse)
        self._btn_random.clicked.connect(self._on_order_random)

        ctrl.addWidget(_vsep())

        # Icons / shapes
        ctrl.addWidget(QLabel(self.tr("Nodes:")))
        self._btn_icons = QRadioButton(self.tr("Icons"))
        self._btn_shapes = QRadioButton(self.tr("Shapes"))
        (self._btn_icons if self._use_icons else self._btn_shapes).setChecked(True)
        _style_grp = QButtonGroup(self)
        _style_grp.addButton(self._btn_icons)
        _style_grp.addButton(self._btn_shapes)
        ctrl.addWidget(self._btn_icons)
        ctrl.addWidget(self._btn_shapes)
        self._btn_shapes.toggled.connect(self._on_node_style_changed)

        ctrl.addStretch()

        layout.addWidget(ctrl_bar)

        sep_line = QFrame()
        sep_line.setFrameShape(QFrame.HLine)
        sep_line.setFrameShadow(QFrame.Sunken)
        layout.addWidget(sep_line)

        # ── Graphics view ─────────────────────────────────────────────────────
        self._view = _SchemaGraphicsView(self)
        layout.addWidget(self._view)

        self._reload()
        theme.notifier.changed.connect(self._on_theme_changed)

    # ── Slots ─────────────────────────────────────────────────────────────────

    def _on_line_type_changed(self):
        self._curved = self._btn_curved.isChecked()
        self._reload()

    def _on_sep_changed(self, value: int):
        self._sep_pos = value
        self._reload()

    def _on_order_forward(self):
        self._reverse = False
        self._random_seed = None
        self._reload()

    def _on_order_reverse(self):
        self._reverse = True
        self._random_seed = None
        self._reload()

    def _on_order_random(self):
        self._reverse = False
        self._random_seed = _random.randint(0, 2**31)
        self._reload()

    def _on_node_style_changed(self):
        self._use_icons = self._btn_icons.isChecked()
        self._reload()

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _draw_kwargs(self) -> dict:
        """The keyword arguments of ``_build_graph`` for this view's settings (lines, spread,
        order, icons) and the display options of the lab, ``include_hidden`` apart."""
        return dict(
            curved=self._curved,
            sep_pos=self._sep_pos,
            use_icons=self._use_icons,
            reverse=self._reverse,
            random_seed=self._random_seed,
            network_colors=self._network_colors,
            network_shapes=self._network_shapes,
            show_nat_network=self._show_nat_network,
            nat_network_name=self._nat_network_name,
            nat_network_color=self._nat_network_color,
            host_network_exploded=self._host_network_exploded,
            host_network_edge_relative_length=self._host_network_edge_relative_length,
            schema_splines=self._schema_splines,
            schema_overlap=self._schema_overlap,
            cable_networks=self._cable_networks,
        )

    def _reload(self):
        # the drawing of the theme shown now; render_pdf() never takes it: a PDF is a white page
        self._drawn_dark = theme.is_dark()
        data = _build_svg_from_machines(self._machines, include_hidden=self._include_hidden,
                                        dark=self._drawn_dark, **self._draw_kwargs())
        self._view.load_svg(data)

    def _on_theme_changed(self):
        # a drawing is made for one theme, by a run of graphviz: made again now for the view on
        # screen; the others (another tab, another project, a project closed since) wait to be shown
        if self.isVisible():
            self._reload()

    def showEvent(self, event):
        super().showEvent(event)
        if self._drawn_dark != theme.is_dark():
            self._reload()

    def render_pdf(self) -> bytes:
        """The schema as this tab draws it (lines, spread, order, icons) in a PDF, without the
        hidden machines whatever the view: what a student may export (File → Export Schema to
        PDF)."""
        return _build_pdf_from_machines(self._machines, include_hidden=False, **self._draw_kwargs())

    def update_data(self, machines: list, network_colors: dict = {},
                    network_shapes: dict = {},
                    show_nat_network: bool = False, nat_network_name: str = '',
                    nat_network_color: str = '',
                    host_network_exploded: bool = False,
                    host_network_edge_relative_length: float = 1.0,
                    schema_splines: str = 'curved', schema_overlap: str = 'prism',
                    cable_networks=()):
        self._machines = machines
        self._network_colors = network_colors
        self._network_shapes = network_shapes
        self._show_nat_network = show_nat_network
        self._nat_network_name = nat_network_name
        self._nat_network_color = nat_network_color
        self._host_network_exploded = host_network_exploded
        self._host_network_edge_relative_length = host_network_edge_relative_length
        self._schema_splines = schema_splines
        self._schema_overlap = schema_overlap
        self._cable_networks = cable_networks
        self._reload()

    def schema_export_args(self) -> list[str]:
        """Return CLI args for `sre export` that mirror the current schema display settings."""
        args = []
        if self._curved:
            args.append("--curved")
        if self._sep_pos != 3:
            args += ["--sep", str(self._sep_pos)]
        if not self._use_icons:
            args.append("--shapes")
        if self._reverse:
            args.append("--reverse")
        if self._random_seed is not None:
            args += ["--random-seed", str(self._random_seed)]
        return args


def _make_slider() -> QSlider:
    s = QSlider(Qt.Horizontal)
    s.setRange(0, 9)
    s.setFixedWidth(90)
    s.setTickPosition(QSlider.TicksBelow)
    s.setTickInterval(1)
    return s
