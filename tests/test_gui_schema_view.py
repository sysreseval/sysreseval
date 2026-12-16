"""
Schema tabs of the GUI: the topology drawn by graphviz from the machines of info.json.  The
Schema tab leaves the hidden machines out; the Full Schema tab of a debug project (whose
info.json lists them) draws them, their links and the networks only they use in red
(schema_view.HIDDEN_COLOR), like their titles in the Terminals tab.  SchemaView.render_pdf()
(File → Export Schema to PDF) is the Schema tab's drawing in a PDF, without the hidden machines
whatever the view.
Offscreen Qt; the graph tests read the DOT source, no graphviz binary needed.
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

import pytest

pytest.importorskip('PySide6')
pytest.importorskip('graphviz')
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from graphviz import Graph  # noqa: E402
from PySide6.QtCore import QByteArray, QTranslator  # noqa: E402
from PySide6.QtGui import QColor, QImage, QPainter  # noqa: E402
from PySide6.QtSvg import QSvgRenderer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from SRE import params  # noqa: E402
from sysreseval.view.schema_view import (HIDDEN_COLOR, UNDERLINE_ID_PREFIX, _build_graph,  # noqa: E402
                                         _build_pdf_from_machines, _build_svg_from_machines,
                                         _svg_file_to_png_bytes, _svg_file_to_png_data_uri, _underline_for_qt)

_app = QApplication.instance() or QApplication([])

RUNNING = '20260101000000@@@test@@@user'
LINUX_ONLY = pytest.mark.skipif(sys.platform != 'linux',
                                reason="ProjectWidget's sibling views load libc.so.6: Linux only")
FR_QM = Path(__file__).parent.parent / 'translations' / 'sysreseval_fr.qm'


def _machine(name, networks, hidden=False, bridged=False, allow_connection=True):
    """A machine as info.json lists it."""
    return {"name": name, "status": "running", "allow_connection": allow_connection, "hidden": hidden,
            "interfaces": [{"network": net, "interface_name": f"eth{i}"} for i, net in enumerate(networks)],
            "ports": [], "bridged": bridged}


# m1 on the lan; a hidden probe on the lan and on a network of its own; a hidden bridged machine
MACHINES = [_machine("m1", ["lan"]),
            _machine("probe", ["lan", "hidden_net"], hidden=True, allow_connection=False),
            _machine("probe2", ["hidden_net"], hidden=True, bridged=True)]
VISIBLE = [m for m in MACHINES if not m["hidden"]]


def _attrs(g, head: str) -> str:
    """The attributes of the node (`m1`) or edge (`probe -- lan`) statement of the DOT source."""
    prefix = f"\t{head} ["
    lines = [line for line in g.body if line.startswith(prefix)]
    assert len(lines) == 1, (head, g.body)
    return lines[0][len(prefix):].rstrip("]")


def _mentions(g, name: str) -> bool:
    return any(re.search(rf"(?<![\w]){re.escape(name)}(?![\w])", line) for line in g.body)


def _red_label(g, head: str) -> bool:
    return f"fontcolor={HIDDEN_COLOR}" in _attrs(g, head)


def _red_line(g, head: str) -> bool:
    return re.search(rf"(?<!\w)color={HIDDEN_COLOR}(?!\w)", _attrs(g, head)) is not None


@pytest.fixture
def fake_pipe(monkeypatch):
    """graphviz's pipe() replaced, no neato needed (SchemaView.__init__ draws the SVG at once):
    every call records the DOT source, the format and the first bytes of the PNG files the source
    embeds, as they are at that moment."""
    calls = []

    def pipe(self, format=None, **kwargs):
        pngs = {p: Path(p).read_bytes()[:8] for p in re.findall(r'"([^"]+\.png)"', self.source)
                if Path(p).exists()}
        calls.append((self.source, format, pngs))
        return b"%PDF-1.7 fake" if format == "pdf" else b"<svg xmlns='http://www.w3.org/2000/svg'/>"

    monkeypatch.setattr(Graph, "pipe", pipe)
    return calls


class TestBuildGraph:
    @pytest.mark.parametrize("use_icons", [False, True])
    def test_schema_leaves_the_hidden_machines_and_their_networks_out(self, use_icons):
        g = _build_graph(MACHINES, use_icons=use_icons)
        assert _mentions(g, "m1") and _mentions(g, "lan")
        assert not _mentions(g, "probe") and not _mentions(g, "probe2") and not _mentions(g, "hidden_net")
        assert not _red_label(g, "m1") and not _red_label(g, "lan") and not _red_line(g, "m1 -- lan")

    def test_schema_is_the_drawing_of_the_visible_machines(self):
        assert _build_graph(MACHINES).source == _build_graph(VISIBLE).source

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_full_schema_draws_the_hidden_machines_in_red(self, use_icons):
        g = _build_graph(MACHINES, use_icons=use_icons, include_hidden=True)
        for name in ("m1", "lan", "probe", "probe2", "hidden_net"):
            assert _mentions(g, name)
        assert _red_label(g, "probe") and _red_label(g, "probe2")
        assert _red_label(g, "hidden_net")  # only hidden machines use it
        assert not _red_label(g, "lan")      # shared with a visible machine
        assert not _red_label(g, "m1")
        assert _red_line(g, "probe -- lan") and _red_line(g, "probe -- hidden_net")
        assert _red_line(g, "probe2 -- hidden_net")
        assert not _red_line(g, "m1 -- lan")
        # the tail label (ethN) of a hidden link is red too
        assert f"fontcolor={HIDDEN_COLOR}" in _attrs(g, "probe -- lan")
        assert "fontcolor" not in _attrs(g, "m1 -- lan")

    def test_full_schema_keeps_the_look_of_the_machines(self):
        g = _build_graph(MACHINES, use_icons=True, include_hidden=True)
        assert params.machine_forbidden_icon_svg_file in _attrs(g, "probe")  # allow_connection False
        assert params.machine_icon_svg_file in _attrs(g, "probe2")
        g = _build_graph(MACHINES, use_icons=False, include_hidden=True)
        assert "fillcolor=tomato" in _attrs(g, "probe")
        assert "fillcolor=white" in _attrs(g, "probe2")

    @pytest.mark.parametrize("exploded", [False, True])
    def test_host_network_link_of_a_hidden_bridged_machine_is_red(self, exploded):
        g = _build_graph(MACHINES, use_icons=False, include_hidden=True, show_nat_network=True,
                         nat_network_name="Internet", host_network_exploded=exploded)
        host = "Internet__probe2" if exploded else "Internet"
        assert _red_line(g, f"probe2 -- {host}")
        assert not _red_label(g, host)  # the host network itself is not hidden

    def test_full_schema_of_a_project_without_hidden_machine_is_the_schema(self):
        assert _build_graph(VISIBLE, include_hidden=True).source == _build_graph(VISIBLE).source

    def test_without_hidden_machine_the_schema_has_no_host_network_link_of_a_hidden_one(self):
        g = _build_graph(MACHINES, use_icons=False, show_nat_network=True, nat_network_name="Internet")
        assert not _mentions(g, "Internet")  # the only bridged machine is hidden


@pytest.mark.skipif(shutil.which("neato") is None, reason="graphviz binaries not installed")
class TestBuildSvg:
    def test_svg_of_the_full_schema_holds_the_hidden_machines(self):
        assert b"probe" not in bytes(_build_svg_from_machines(MACHINES, use_icons=False))
        svg = bytes(_build_svg_from_machines(MACHINES, use_icons=False, include_hidden=True))
        assert b"probe" in svg and b"hidden_net" in svg

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_pdf_of_the_schema_is_rendered_by_graphviz(self, use_icons):
        # with icons: graphviz reads the PNG files Qt wrote
        assert _build_pdf_from_machines(MACHINES, use_icons=use_icons).startswith(b"%PDF")


def _write_info(project_dir: Path, **fields):
    (project_dir / params.info_json_name).write_text(json.dumps({
        "lab_name": "test", "machines": MACHINES, "informations": "Public text.", "questions": [], **fields}))


@LINUX_ONLY
class TestProjectWidget:
    @pytest.fixture
    def project_dir(self, tmp_pub_dir):
        d = Path(params.sre_projects_dir) / RUNNING
        d.mkdir(parents=True)
        return d

    @staticmethod
    def _titles(widget) -> list:
        return [widget._tabs.tabText(i) for i in range(widget._tabs.count())]

    def test_debug_project_has_the_full_schema_tab_after_the_schema(self, project_dir):
        from sysreseval.project_widget import ProjectWidget
        _write_info(project_dir, debug_project=True)
        widget = ProjectWidget(project_dir)
        tabs = widget._tabs
        assert widget._full_schema_view is not None
        assert tabs.indexOf(widget._full_schema_view) == tabs.indexOf(widget._schema_view) + 1
        assert tabs.tabText(tabs.indexOf(widget._full_schema_view)) == "Full Schema"
        assert widget._full_schema_view._include_hidden
        assert not widget._schema_view._include_hidden

    def test_normal_project_has_no_full_schema_tab(self, project_dir):
        from sysreseval.project_widget import ProjectWidget
        _write_info(project_dir)
        widget = ProjectWidget(project_dir)
        assert widget._full_schema_view is None
        assert "Full Schema" not in self._titles(widget)
        assert self._titles(widget)[0] == "Schema"

    def test_refresh_updates_both_schemas(self, project_dir):
        from sysreseval.project_widget import ProjectWidget
        _write_info(project_dir, debug_project=True)
        widget = ProjectWidget(project_dir)
        more = MACHINES + [_machine("m2", ["lan"])]
        os.utime(project_dir / params.info_json_name, (1, 1))
        _write_info(project_dir, debug_project=True, machines=more)
        assert widget.refresh() is True
        names = ["m1", "probe", "probe2", "m2"]
        assert [m["name"] for m in widget._full_schema_view._machines] == names
        assert [m["name"] for m in widget._schema_view._machines] == names

    def test_render_schema_pdf_is_the_schema_not_the_full_schema(self, project_dir, fake_pipe):
        from sysreseval.project_widget import ProjectWidget
        _write_info(project_dir, debug_project=True)
        widget = ProjectWidget(project_dir)
        widget._schema_view._sep_pos, widget._schema_view._use_icons = 8, False
        widget._full_schema_view._reverse, widget._full_schema_view._use_icons = True, False
        assert widget.render_schema_pdf() == b"%PDF-1.7 fake"
        source, fmt, _ = fake_pipe[-1]
        assert fmt == "pdf"
        assert source == _build_graph(VISIBLE, curved=widget._schema_view._curved, sep_pos=8,
                                      use_icons=False).source
        assert not re.search(r"\bprobe\b", source)

    @pytest.mark.skipif(not FR_QM.exists(), reason="translations not compiled")
    def test_french_title(self, project_dir):
        from sysreseval.project_widget import ProjectWidget
        _write_info(project_dir, debug_project=True)
        translator = QTranslator()
        assert translator.load(str(FR_QM))
        _app.installTranslator(translator)
        try:
            widget = ProjectWidget(project_dir)
            assert self._titles(widget)[:2] == ["Schéma", "Schéma complet"]
        finally:
            _app.removeTranslator(translator)


# ---------------------------------------------------------------------------
# network shapes: a graphviz shape, or an icon (params.network_shape_icons: the cloud)
# ---------------------------------------------------------------------------

GRAPHICS = Path(__file__).parent.parent / 'graphics'
CLOUD_SVG = str(GRAPHICS / 'cloud.svg')
GATEWAY = [_machine("gw", ["lan", "core"])]


class TestNetworkShapes:
    def test_a_cloud_network_is_drawn_as_the_cloud_icon(self):
        g = _build_graph(GATEWAY, use_icons=True, network_shapes={"core": "cloud"})
        core = _attrs(g, "core")
        assert params.cloud_icon_svg_file in core and "shape=none" in core and "labelloc=b" in core
        assert "fillcolor" not in core
        assert params.switch_icon_svg_file in _attrs(g, "lan")      # the other network keeps the switch icon

    def test_a_coloured_cloud_gets_a_filled_box_behind_it_like_a_switch(self):
        g = _build_graph(GATEWAY, use_icons=True, network_shapes={"core": "cloud"},
                         network_colors={"core": "pink", "lan": "lightyellow"})
        core, lan = _attrs(g, "core"), _attrs(g, "lan")
        assert params.cloud_icon_svg_file in core and "shape=box" in core and "fillcolor=pink" in core
        assert params.switch_icon_svg_file in lan and "shape=box" in lan and "fillcolor=lightyellow" in lan

    def test_without_icons_a_cloud_is_the_default_network_shape(self):
        g = _build_graph(GATEWAY, use_icons=False, network_shapes={"core": "cloud"})
        core = _attrs(g, "core")
        assert f"shape={params.default_network_shape}" in core and "image" not in core and "cloud" not in core

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_a_graphviz_shape_is_passed_through(self, use_icons):
        g = _build_graph(GATEWAY, use_icons=use_icons, network_shapes={"core": "hexagon"})
        core = _attrs(g, "core")
        assert "shape=hexagon" in core and "image" not in core

    def test_the_cloud_icon_is_a_valid_svg_inlined_in_the_schema(self, monkeypatch):
        assert _svg_file_to_png_data_uri(CLOUD_SVG) is not None
        if not shutil.which("neato"):
            pytest.skip("graphviz not installed")
        monkeypatch.setattr(params, "network_shape_icons", {"cloud": CLOUD_SVG})
        monkeypatch.setattr(params, "switch_icon_svg_file", str(GRAPHICS / 'switch.svg'))
        monkeypatch.setattr(params, "machine_icon_svg_file", str(GRAPHICS / 'machine.svg'))
        svg = bytes(_build_svg_from_machines(GATEWAY, use_icons=True, network_shapes={"core": "cloud"}))
        assert b"data:image/png;base64" in svg and b"cloud.svg" not in svg


# ---------------------------------------------------------------------------
# File → Export Schema to PDF: SchemaView.render_pdf()
# ---------------------------------------------------------------------------

class TestSchemaPdf:
    """The Schema tab's drawing in a PDF, without the hidden machines whatever the view: graphviz's
    pipe() is faked, the DOT source is checked."""

    @staticmethod
    def _view(include_hidden=False):
        from sysreseval.view.schema_view import SchemaView
        view = SchemaView(MACHINES, include_hidden=include_hidden)
        view._use_icons = False
        return view

    def test_render_pdf_leaves_the_hidden_machines_out_even_in_the_full_schema(self, fake_pipe):
        view = self._view(include_hidden=True)
        assert view.render_pdf() == b"%PDF-1.7 fake"
        source, fmt, _ = fake_pipe[-1]
        assert fmt == "pdf"
        assert re.search(r"\bm1\b", source) and re.search(r"\blan\b", source)
        for name in ("probe", "probe2", "hidden_net"):
            assert not re.search(rf"\b{name}\b", source)

    def test_render_pdf_follows_the_tab_settings(self, fake_pipe):
        view = self._view()
        view._curved, view._sep_pos, view._reverse = False, 7, True
        view.render_pdf()
        source, _, _ = fake_pipe[-1]
        # the DOT source does not depend on the output format
        assert source == _build_graph(VISIBLE, curved=False, sep_pos=7, use_icons=False, reverse=True).source
        view._random_seed = 12
        view.render_pdf()
        assert fake_pipe[-1][0] == _build_graph(VISIBLE, curved=False, sep_pos=7, use_icons=False,
                                                reverse=True, random_seed=12).source

    def test_render_pdf_embeds_png_icons_of_a_temporary_directory(self, fake_pipe):
        view = self._view()
        view._use_icons = True
        view.render_pdf()
        source, _, pngs = fake_pipe[-1]
        assert ".svg" not in source
        assert len(pngs) == 2                                   # the machine and the switch icons
        assert all(head.startswith(b"\x89PNG") for head in pngs.values())
        assert not any(Path(p).exists() for p in pngs)          # removed with the directory

    def test_png_bytes_of_an_icon(self):
        data = _svg_file_to_png_bytes(CLOUD_SVG)
        assert data.startswith(b"\x89PNG")
        img = QImage.fromData(data)
        assert (img.width(), img.height()) == (200, 120)        # the size the SVG declares
        assert _svg_file_to_png_data_uri(CLOUD_SVG).startswith("data:image/png;base64,")
        assert _svg_file_to_png_bytes(str(GRAPHICS / "missing.svg")) is None


# ---------------------------------------------------------------------------
# A cable-hub (info.json "cable_networks"): one line between its two machines
# ---------------------------------------------------------------------------

CABLE = [_machine("pc1", ["lan1"]), _machine("r1", ["lan1", "wan"]), _machine("r2", ["wan"]),
         _machine("probe", ["wan"], hidden=True, allow_connection=False)]
# a statement about the network wan (its node, a link to it): the name written on the line of a
# cable is not one
WAN = re.compile(r"^\t(?:wan \[|wan -- |\w+ -- wan )", re.M)
WAN_ON_THE_LINE = "label=<<B><U>wan</U></B>>"


class TestCableHub:
    def test_the_graph_of_the_view_draws_the_line(self):
        g = _build_graph(CABLE, cable_networks=["wan"], use_icons=False)
        assert not WAN.search(g.source) and not _mentions(g, "probe")
        assert _attrs(g, "r1 -- r2").startswith(f"{WAN_ON_THE_LINE} headlabel=eth0 taillabel=eth1 weight=2")
        # without the names (an info.json written before the cable-hubs): the hub of before
        plain = _build_graph(CABLE, use_icons=False)
        assert _mentions(plain, "wan") and plain.source == _build_graph(CABLE, cable_networks=(),
                                                                        use_icons=False).source

    def test_the_full_schema_draws_the_hub_of_the_hidden_machine(self):
        g = _build_graph(CABLE, cable_networks={"wan"}, use_icons=False, include_hidden=True)
        assert _red_label(g, "wan") and _red_line(g, "probe -- wan") and not _red_line(g, "r1 -- wan")

    def test_the_two_views(self, fake_pipe):
        from sysreseval.view.schema_view import SchemaView
        SchemaView(CABLE, cable_networks={"wan"})
        source = fake_pipe[-1][0]
        assert "r1 -- r2" in source and not WAN.search(source) and WAN_ON_THE_LINE in source
        SchemaView(CABLE, cable_networks={"wan"}, include_hidden=True)
        source = fake_pipe[-1][0]
        assert "r1 -- wan" in source and "probe -- wan" in source and "r1 -- r2" not in source
        SchemaView(CABLE)
        assert "r1 -- wan" in fake_pipe[-1][0]

    def test_update_data_follows_info_json(self, fake_pipe):
        from sysreseval.view.schema_view import SchemaView
        view = SchemaView(CABLE)
        assert "r1 -- wan" in fake_pipe[-1][0]
        view.update_data(CABLE, cable_networks={"wan"})
        assert "r1 -- r2" in fake_pipe[-1][0] and not WAN.search(fake_pipe[-1][0])
        assert WAN_ON_THE_LINE in fake_pipe[-1][0]
        view.update_data(CABLE)          # the key is gone: the hub again
        assert "r1 -- wan" in fake_pipe[-1][0]

    def test_the_pdf_of_the_full_schema_view_draws_the_line(self, fake_pipe):
        """The PDF never has the hidden machines: the cable-hub is a line there, whatever the view."""
        from sysreseval.view.schema_view import SchemaView
        view = SchemaView(CABLE, cable_networks={"wan"}, include_hidden=True)
        view._use_icons = False
        assert view.render_pdf() == b"%PDF-1.7 fake"
        source, fmt, _ = fake_pipe[-1]
        assert fmt == "pdf" and "r1 -- r2" in source and not WAN.search(source) and "probe" not in source
        assert WAN_ON_THE_LINE in source
        assert source == _build_graph(CABLE, cable_networks={"wan"}, curved=view._curved, use_icons=False).source

    @pytest.mark.skipif(shutil.which("neato") is None, reason="graphviz binaries not installed")
    def test_rendered(self):
        svg = bytes(_build_svg_from_machines(CABLE, cable_networks={"wan"}, use_icons=False))
        assert b"r1&#45;&#45;r2" in svg and b"<title>wan</title>" not in svg
        assert svg.count(b"wan") == 1 and re.search(rb'<text [^>]*font-weight="bold"[^>]*>wan</text>', svg)
        assert _build_pdf_from_machines(CABLE, cable_networks={"wan"}, use_icons=False).startswith(b"%PDF")

    @LINUX_ONLY
    def test_project_widget(self, tmp_pub_dir):
        from sysreseval.project_widget import ProjectWidget
        project_dir = Path(params.sre_projects_dir) / RUNNING
        project_dir.mkdir(parents=True)
        _write_info(project_dir, machines=CABLE, debug_project=True,
                    **{params.info_cable_networks_keyword: ["wan"]})
        widget = ProjectWidget(project_dir)
        assert widget._schema_view._cable_networks == {"wan"}
        assert widget._full_schema_view._cable_networks == {"wan"}
        os.utime(project_dir / params.info_json_name, (1, 1))
        _write_info(project_dir, machines=CABLE, debug_project=True)
        assert widget.refresh() is True
        assert widget._schema_view._cable_networks == set() == widget._full_schema_view._cable_networks


# ---------------------------------------------------------------------------
# the underlined names of the networks: drawn for Qt
# ---------------------------------------------------------------------------

UNDERLINED = [_machine("pc1", ["lan1"]), _machine("r1", ["lan1", "wan"]), _machine("r2", ["wan"]),
              _machine("probe", ["wan", "spy"], hidden=True)]
TAGGED = re.compile(rf'<text id="{UNDERLINE_ID_PREFIX}\d+" (?P<attrs>[^>]*)>(?P<name>[^<]*)</text>'
                    r'<line (?P<line>[^>]*)/>')
NEEDS_NEATO = pytest.mark.skipif(shutil.which("neato") is None, reason="graphviz binaries not installed")


def _attribute(attrs: str, name: str):
    m = re.search(rf'(?<![\w-]){name}="([^"]*)"', attrs)
    return m.group(1) if m else None


def _schema_svg(**kwargs) -> str:
    return _build_graph(UNDERLINED, cable_networks={"wan"}, **kwargs).pipe(format="svg").decode()


def _image(svg: str) -> QImage:
    renderer = QSvgRenderer(QByteArray(svg.encode()))
    image = QImage(renderer.defaultSize(), QImage.Format.Format_ARGB32)
    image.fill(QColor("white"))
    painter = QPainter(image)
    renderer.render(painter)
    painter.end()
    return image


def _differing_pixels(a: QImage, b: QImage) -> list:
    assert a.size() == b.size()
    return [(x, y) for y in range(a.height()) for x in range(a.width()) if a.pixel(x, y) != b.pixel(x, y)]


@NEEDS_NEATO
class TestUnderlineForQt:
    """Graphviz writes the underline of the name of a network as ``text-decoration``, which
    QSvgRenderer does not draw: the Schema tabs get a line under each such name."""

    def test_qt_draws_no_text_decoration(self):
        """Why the lines are there: should a later Qt draw it, the lines would double it."""
        svg = _schema_svg(use_icons=False)
        assert 'text-decoration="underline"' in svg
        assert not _differing_pixels(_image(svg), _image(svg.replace(' text-decoration="underline"', '')))

    @pytest.mark.parametrize("use_icons", [False, True])
    @pytest.mark.parametrize("dark", [False, True])
    @pytest.mark.parametrize("include_hidden", [False, True])
    def test_a_line_under_each_underlined_name(self, use_icons, dark, include_hidden):
        svg = _schema_svg(use_icons=use_icons, dark=dark, include_hidden=include_hidden)
        out = _underline_for_qt(svg)
        found = list(TAGGED.finditer(out))
        names = ["lan1", "spy", "wan"] if include_hidden else ["lan1", "wan"]
        assert sorted(m.group("name") for m in found) == names
        for m in found:
            attrs, line = m.group("attrs"), m.group("line")
            baseline, size = float(_attribute(attrs, "y")), float(_attribute(attrs, "font-size"))
            y1, y2 = float(_attribute(line, "y1")), float(_attribute(line, "y2"))
            assert y1 == y2 == pytest.approx(baseline + max(1, 0.1 * size), abs=0.01)
            # as wide as the name as Qt draws it, from where the text starts
            width = float(_attribute(line, "x2")) - float(_attribute(line, "x1"))
            assert 1.5 * size < width < 4 * size, (m.group("name"), width)
            assert float(_attribute(line, "x1")) == pytest.approx(float(_attribute(attrs, "x")), abs=1)
            # in the colour of the text: red for the hidden ones, the light one of the dark page
            assert _attribute(line, "stroke") == (_attribute(attrs, "fill") or "black")
            assert float(_attribute(line, "stroke-width")) == pytest.approx(size / 14, abs=0.01)
        if include_hidden:
            spy = next(m for m in found if m.group("name") == "spy")
            assert _attribute(spy.group("attrs"), "fill") not in (None, "black")     # a red of its own
            assert _attribute(spy.group("line"), "stroke") == _attribute(spy.group("attrs"), "fill")
        # nothing else of the SVG changes
        assert re.sub(rf' id="{UNDERLINE_ID_PREFIX}\d+"', "", re.sub(r"<line [^>]*/>", "", out)) == svg

    def test_the_lines_are_drawn_under_the_names_only(self):
        """In the image Qt draws, what the lines add lies in their own boxes (the page and the
        graph coordinates are one: graphviz's group is translated, not scaled)."""
        svg = _schema_svg(use_icons=False)
        out = _underline_for_qt(svg)
        tx, ty = map(float, re.search(r'<g id="graph0"[^>]*translate\(([-\d.]+) ([-\d.]+)\)', svg).groups())
        boxes = []
        for m in TAGGED.finditer(out):
            line = m.group("line")
            x1, x2, y = (float(_attribute(line, k)) for k in ("x1", "x2", "y1"))
            boxes.append((x1 + tx - 2, x2 + tx + 2, y + ty - 2, y + ty + 2))
        changed = _differing_pixels(_image(svg), _image(out))
        assert changed
        assert all(any(left <= x <= right and top <= y <= bottom for left, right, top, bottom in boxes)
                   for x, y in changed)
        # each name has its line
        assert all(any(left <= x <= right and top <= y <= bottom for x, y in changed)
                   for left, right, top, bottom in boxes)

    def test_nothing_to_underline(self):
        svg = _build_graph([_machine("m1", [])]).pipe(format="svg").decode()
        assert "text-decoration" not in svg and _underline_for_qt(svg) == svg
        assert _underline_for_qt("not an svg") == "not an svg"

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_the_svg_of_the_view(self, use_icons):
        svg = bytes(_build_svg_from_machines(UNDERLINED, cable_networks={"wan"}, use_icons=use_icons)).decode()
        assert sorted(m.group("name") for m in TAGGED.finditer(svg)) == ["lan1", "wan"]
        if use_icons:
            assert "data:image/png;base64," in svg      # the icons are inlined before the names are measured

