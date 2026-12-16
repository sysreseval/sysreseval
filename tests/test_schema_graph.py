"""
SRE.schema_graph: the graphviz graph of the schema of a lab, shared by the GUI Schema tabs
(sysreseval.view.schema_view), the schema PDF of `sre export` and the web front-end, Qt-free.
The graph tests read the DOT source, no graphviz binary needed; the rendering tests need neato.
"""
import ast
import base64
import random
import re
import shlex
import shutil
from dataclasses import asdict, dataclass, fields
from pathlib import Path

import pytest

pytest.importorskip('graphviz')

from SRE import params  # noqa: E402
from SRE import schema_graph  # noqa: E402
from SRE import theme_colors  # noqa: E402
from SRE.common import InfoInterface, InfoMachine  # noqa: E402
from SRE.lib_sre import Data0, Machine, NetAdapter, NetScheme0, Network  # noqa: E402
from SRE.schema_graph import (HIDDEN_COLOR, SchemaMachine, SchemaTopology, build_graph, inline_icons,  # noqa: E402
                              network_label, parse_order, render_schema_pdf, render_schema_svg, svg_file_to_data_uri,
                              svg_file_to_png, topology_from_info, topology_from_net_scheme)

GRAPHICS = str(Path(__file__).parent.parent / 'graphics')
NEEDS_NEATO = pytest.mark.skipif(shutil.which("neato") is None, reason="graphviz binaries not installed")
TOPOLOGY_OPTIONS = {f.name for f in fields(SchemaTopology)} - {"machines"}


def _machine(name, networks, hidden=False, bridged=False, allow_connection=True, color="", shape=""):
    """A machine as info.json lists it."""
    return {"name": name, "status": "running", "allow_connection": allow_connection, "hidden": hidden,
            "interfaces": [{"network": net, "interface_name": f"eth{i}"} for i, net in enumerate(networks)],
            "ports": [], "bridged": bridged, "color": color, "shape": shape}


def _graph(machines, **kwargs):
    """The graph of the machines of an info.json: the topology options of *kwargs* go in the info
    dict (``topology_from_info``), the others to ``build_graph``."""
    info = {"machines": machines, **{k: v for k, v in kwargs.items() if k in TOPOLOGY_OPTIONS}}
    return build_graph(topology_from_info(info), **{k: v for k, v in kwargs.items() if k not in TOPOLOGY_OPTIONS})


# m1 on the lan; a hidden probe on the lan and on a network of its own; a hidden bridged machine
MACHINES = [_machine("m1", ["lan"]),
            _machine("probe", ["lan", "hidden_net"], hidden=True, allow_connection=False),
            _machine("probe2", ["hidden_net"], hidden=True, bridged=True)]
VISIBLE = [m for m in MACHINES if not m["hidden"]]
GATEWAY = [_machine("gw", ["lan", "core"])]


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


def _node_order(g) -> list:
    """The names of the node statements of the DOT source, in order."""
    return [m.group(1) for line in g.body for m in [re.match(r"\t([\w]+) \[", line)] if m]


def _edge_order(g) -> list:
    return [m.group(1) for line in g.body for m in [re.match(r"\t(\w+ -- \w+) \[", line)] if m]


class TestModule:
    def test_qt_free(self):
        """The web server imports it without PySide6 (nor Kathara through lib_sre)."""
        tree = ast.parse(open(schema_graph.__file__).read())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or '')
        assert not {m for m in imported if m.split('.')[0] in ('PySide6', 'sysreseval', 'Kathara')}
        assert not any(m in ('lib_sre', 'SRE.lib_sre') for m in imported)


# ---------------------------------------------------------------------------
# the hidden machines (ported from tests/test_gui_schema_view.py::TestBuildGraph)
# ---------------------------------------------------------------------------

class TestBuildGraph:
    @pytest.mark.parametrize("use_icons", [False, True])
    def test_schema_leaves_the_hidden_machines_and_their_networks_out(self, use_icons):
        g = _graph(MACHINES, use_icons=use_icons)
        assert _mentions(g, "m1") and _mentions(g, "lan")
        assert not _mentions(g, "probe") and not _mentions(g, "probe2") and not _mentions(g, "hidden_net")
        assert not _red_label(g, "m1") and not _red_label(g, "lan") and not _red_line(g, "m1 -- lan")

    def test_schema_is_the_drawing_of_the_visible_machines(self):
        assert _graph(MACHINES).source == _graph(VISIBLE).source

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_full_schema_draws_the_hidden_machines_in_red(self, use_icons):
        g = _graph(MACHINES, use_icons=use_icons, include_hidden=True)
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
        g = _graph(MACHINES, use_icons=True, include_hidden=True)
        assert params.machine_forbidden_icon_svg_file in _attrs(g, "probe")  # allow_connection False
        assert params.machine_icon_svg_file in _attrs(g, "probe2")
        g = _graph(MACHINES, use_icons=False, include_hidden=True)
        assert "fillcolor=tomato" in _attrs(g, "probe")
        assert "fillcolor=white" in _attrs(g, "probe2")

    @pytest.mark.parametrize("exploded", [False, True])
    def test_host_network_link_of_a_hidden_bridged_machine_is_red(self, exploded):
        g = _graph(MACHINES, use_icons=False, include_hidden=True, show_nat_network=True,
                   nat_network_name="Internet", host_network_exploded=exploded)
        host = "Internet__probe2" if exploded else "Internet"
        assert _red_line(g, f"probe2 -- {host}")
        assert not _red_label(g, host)  # the host network itself is not hidden

    def test_full_schema_of_a_project_without_hidden_machine_is_the_schema(self):
        assert _graph(VISIBLE, include_hidden=True).source == _graph(VISIBLE).source

    def test_without_hidden_machine_the_schema_has_no_host_network_link_of_a_hidden_one(self):
        g = _graph(MACHINES, use_icons=False, show_nat_network=True, nat_network_name="Internet")
        assert not _mentions(g, "Internet")  # the only bridged machine is hidden


# ---------------------------------------------------------------------------
# the machines, the host network and the graph attributes
# ---------------------------------------------------------------------------

BRIDGED = [_machine("gw", ["lan", "dmz"], bridged=True), _machine("pc", ["lan"]),
           _machine("srv", ["dmz"], bridged=True, allow_connection=False, color="pink")]


class TestMachines:
    def test_machine_icons_and_shapes(self):
        g = _graph(BRIDGED, use_icons=True)
        gw, srv = _attrs(g, "gw"), _attrs(g, "srv")
        assert params.machine_icon_svg_file in gw and "shape=none" in gw and "labelloc=b" in gw
        # a coloured machine: the icon on a filled box; a closed one: the forbidden icon
        assert params.machine_icon_svg_file in srv and "shape=box" in srv and "fillcolor=pink" in srv
        g = _graph([_machine("pc", ["lan"], allow_connection=False)], use_icons=True)
        assert params.machine_forbidden_icon_svg_file in _attrs(g, "pc")

    def test_machine_shapes_without_icons(self):
        g = _graph(BRIDGED, use_icons=False)
        assert f"shape={params.default_machine_shape}" in _attrs(g, "gw") and "fillcolor=white" in _attrs(g, "gw")
        assert "fillcolor=pink" in _attrs(g, "srv")
        g = _graph([_machine("pc", ["lan"], allow_connection=False)], use_icons=False)
        assert "fillcolor=tomato" in _attrs(g, "pc")

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_a_machine_shape_of_the_lab_is_a_graphviz_shape(self, use_icons):
        g = _graph([_machine("r", ["lan"], shape="hexagon", color="yellow")], use_icons=use_icons)
        r = _attrs(g, "r")
        assert "shape=hexagon" in r and "fillcolor=yellow" in r and "image" not in r

    def test_links(self):
        g = _graph(BRIDGED)
        assert "taillabel=eth1" in _attrs(g, "gw -- dmz") and "weight=2" in _attrs(g, "gw -- dmz")
        assert "taillabel=eth0" in _attrs(g, "pc -- lan")

    def test_host_network(self):
        g = _graph(BRIDGED, show_nat_network=True, nat_network_name="Internet", nat_network_color="",
                   host_network_edge_relative_length=0.5)
        internet = _attrs(g, "Internet")
        assert f"shape={params.default_host_network_shape}" in internet
        assert f"fillcolor={params.default_host_network_color}" in internet
        # the host link takes the next interface number of the machine
        assert "taillabel=eth2" in _attrs(g, "gw -- Internet") and "len=0.5" in _attrs(g, "gw -- Internet")
        assert "taillabel=eth1" in _attrs(g, "srv -- Internet")
        assert not _mentions(g, "pc -- Internet")

    def test_exploded_host_network(self):
        g = _graph(BRIDGED, show_nat_network=True, nat_network_name="Internet", nat_network_color="cyan",
                   host_network_exploded=True)
        assert not any(line.startswith("\tInternet [") for line in g.body)
        for machine in ("gw", "srv"):
            host = _attrs(g, f"Internet__{machine}")
            assert "fillcolor=cyan" in host and "<<B> Internet </B>>" in host
            assert _attrs(g, f"{machine} -- Internet__{machine}")

    def test_no_host_network_without_bridged_machine(self):
        g = _graph(GATEWAY, show_nat_network=True, nat_network_name="Internet")
        assert not _mentions(g, "Internet")

    def test_graph_attributes(self):
        g = _graph(GATEWAY, curved=True, sep_pos=5, schema_splines="spline", schema_overlap="scale")
        assert "splines=spline" in g.source and 'sep="+50"' in g.source and "overlap=scale" in g.source
        assert "splines=line" in _graph(GATEWAY, curved=False).source
        assert 'sep="+30"' in _graph(GATEWAY).source

    def test_format_does_not_change_the_source(self):
        assert build_graph(topology_from_info({"machines": GATEWAY}), fmt="pdf").source == \
            build_graph(topology_from_info({"machines": GATEWAY}), fmt="svg").source
        assert build_graph(topology_from_info({"machines": GATEWAY}), fmt="pdf").format == "pdf"


# ---------------------------------------------------------------------------
# the drawing of the dark theme
# ---------------------------------------------------------------------------

LINE = theme_colors.COLORS[theme_colors.SCHEMA_LINE].dark
DARK_HIDDEN = theme_colors.COLORS[theme_colors.SCHEMA_HIDDEN].dark


def _quoted(value: str) -> str:
    """*value* as the DOT source writes it: a ``#rrggbb`` colour is quoted."""
    return f'"{value}"' if value.startswith('#') else value


class TestDark:
    COLOURED = [_machine("pc", ["lan"], color="lightyellow"), _machine("srv", ["lan"], allow_connection=False),
                _machine("box", ["lan"], shape="box")]

    @pytest.mark.parametrize("use_icons", [False, True])
    @pytest.mark.parametrize("include_hidden", [False, True])
    def test_without_it_the_source_is_the_one_of_before_the_themes(self, use_icons, include_hidden):
        plain = _graph(MACHINES, use_icons=use_icons, include_hidden=include_hidden)
        assert _graph(MACHINES, use_icons=use_icons, include_hidden=include_hidden, dark=False).source == plain.source
        for word in ("bgcolor", "transparent", LINE, DARK_HIDDEN):
            assert word not in plain.source, word
        assert _graph(MACHINES, use_icons=use_icons, include_hidden=include_hidden, dark=True).source != plain.source

    def test_no_page_and_light_lines(self):
        g = _graph(GATEWAY, dark=True, use_icons=False)
        assert "\tbgcolor=transparent" in g.source
        assert f"\tnode [color={_quoted(LINE)}]" in g.source
        assert f"\tedge [color={_quoted(LINE)} fontcolor={_quoted(LINE)}]" in g.source
        assert "fontcolor" not in _attrs(g, "gw -- lan")       # the default of the edges

    def test_the_text_of_a_filled_node_stays_black(self):
        """The fill colours are those of the light theme, the lab's included: light ones, with
        the default black text of graphviz inside."""
        g = _graph(self.COLOURED, dark=True, use_icons=False)
        for name, fill in (("pc", "lightyellow"), ("srv", "tomato"), ("box", "white"), ("lan", "lightblue")):
            assert f"fillcolor={fill}" in _attrs(g, name) and "fontcolor" not in _attrs(g, name), name
        assert _attrs(g, "pc") == _attrs(_graph(self.COLOURED, use_icons=False), "pc")

    def test_the_name_of_an_icon_is_drawn_in_the_colour_of_the_lines(self):
        g = _graph(self.COLOURED, dark=True, use_icons=True)
        for name in ("srv", "lan", "pc"):           # written across the icon and beyond it, on the page
            assert f"fontcolor={_quoted(LINE)}" in _attrs(g, name), name
        assert "shape=none" in _attrs(g, "srv") and "shape=none" in _attrs(g, "lan")
        assert "fontcolor" not in _attrs(g, "box")   # a shape of the lab: its name is inside the fill

    def test_the_icons_are_the_dark_files(self):
        """A light name across a light grey icon cannot be read: the icons of the dark drawing
        are dark, the same ones for every node."""
        g = _graph(self.COLOURED + [_machine("m9", ["core"])], dark=True, use_icons=True,
                   network_shapes={"core": "cloud"})
        dark = theme_colors.dark_icon_name
        assert f'image="{dark(params.machine_icon_svg_file)}"' in _attrs(g, "pc")
        assert f'image="{dark(params.machine_icon_svg_file)}"' in _attrs(g, "m9")
        assert f'image="{dark(params.machine_forbidden_icon_svg_file)}"' in _attrs(g, "srv")
        assert f'image="{dark(params.switch_icon_svg_file)}"' in _attrs(g, "lan")
        assert f'image="{dark(params.cloud_icon_svg_file)}"' in _attrs(g, "core")
        assert "image" not in _attrs(g, "box")
        light = _graph(self.COLOURED, use_icons=True)
        # (the suffix of the files, not a word: the checkout itself may be in a directory named so)
        assert theme_colors.DARK_ICON_SUFFIX not in light.source
        assert f'image="{params.machine_icon_svg_file}"' in _attrs(light, "pc")

    def test_the_colour_of_a_lab_is_the_outline_of_an_icon(self):
        """Light theme: the icon in a box filled with the colour, the name in black on it and
        beyond.  Dark theme: that black would go on across the dark page."""
        networks = {"lan": "palegreen"}
        light = _graph(self.COLOURED, use_icons=True, network_colors=networks)
        dark = _graph(self.COLOURED, dark=True, use_icons=True, network_colors=networks)
        for name, colour in (("pc", "lightyellow"), ("lan", "palegreen")):
            assert "style=filled" in _attrs(light, name) and f"fillcolor={colour}" in _attrs(light, name), name
            attrs = _attrs(dark, name)
            assert "style" not in attrs and "fillcolor" not in attrs, name
            assert re.search(rf"(?<!\w)color={colour}(?!\w)", attrs) and "shape=box" in attrs, name
            assert f"penwidth={schema_graph.DARK_ICON_OUTLINE_WIDTH}" in attrs, name
        assert "penwidth" not in _attrs(dark, "srv")
        # the same sizes: the layout of the two themes is the same
        for name in ("pc", "lan", "srv"):
            for size in ("width", "height", "fixedsize"):
                pattern = rf"(?<!pen){size}=\S+"
                assert re.findall(pattern, _attrs(dark, name)) == re.findall(pattern, _attrs(light, name)), name

    def test_an_icon_without_a_dark_file_is_drawn_as_it_is(self, tmp_path, monkeypatch):
        own = tmp_path / "antenna.svg"
        own.write_text((Path(GRAPHICS) / "cloud.svg").read_text())
        monkeypatch.setattr(params, "network_shape_icons", {"antenna": str(own)})
        g = _graph(GATEWAY, dark=True, use_icons=True, network_shapes={"core": "antenna"})
        assert f'image="{own}"' in _attrs(g, "core")
        (tmp_path / "antenna-dark.svg").write_text(theme_colors.dark_icon(own.read_text()))
        g = _graph(GATEWAY, dark=True, use_icons=True, network_shapes={"core": "antenna"})
        assert f'image="{tmp_path / "antenna-dark.svg"}"' in _attrs(g, "core")

    def test_the_png_conversions_of_a_caller_take_the_dark_files(self):
        asked = []
        _graph(GATEWAY, dark=True, use_icons=True, icon=lambda path: asked.append(path) or path)
        assert asked and all(path.endswith(theme_colors.DARK_ICON_SUFFIX) for path in asked)

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_the_hidden_machines_in_the_red_of_the_dark_theme(self, use_icons):
        """What is drawn on the page (the links, their interface names, a name under an icon): the
        lighter red.  A name inside a filled shape is on a fill of the light theme and keeps the
        red of that theme (the lighter one is lost on the tomato of a machine without connection)."""
        g = _graph(MACHINES, dark=True, use_icons=use_icons, include_hidden=True)
        red = _quoted(DARK_HIDDEN)
        for name in ("probe", "probe2", "hidden_net"):
            if use_icons:
                assert "shape=none" in _attrs(g, name) and f"fontcolor={red}" in _attrs(g, name), name
                assert not _red_label(g, name), name
            else:
                assert "style=filled" in _attrs(g, name) and _red_label(g, name) and red not in _attrs(g, name), name
        for link in ("probe -- lan", "probe -- hidden_net", "probe2 -- hidden_net"):
            assert f"color={red}" in _attrs(g, link) and f"fontcolor={red}" in _attrs(g, link), link
        assert red not in _attrs(g, "m1") and "color" not in _attrs(g, "m1 -- lan").replace("fontcolor", "")
        assert not _red_line(g, "probe -- lan")     # not the red of the light theme

    def test_the_colours_of_the_dark_theme(self):
        assert LINE != "black" and DARK_HIDDEN != HIDDEN_COLOR
        assert theme_colors.COLORS[theme_colors.SCHEMA_LINE].light == "black"       # graphviz's default
        assert theme_colors.COLORS[theme_colors.SCHEMA_HIDDEN].light == HIDDEN_COLOR

    @NEEDS_NEATO
    def test_the_svg_has_no_white_page(self):
        info = {"machines": MACHINES}
        light = render_schema_svg(info, use_icons=False, include_hidden=True)
        dark = render_schema_svg(info, use_icons=False, include_hidden=True, dark=True)
        assert re.search(r'<polygon fill="white" stroke="(none|transparent)" points=', light)
        assert not re.search(r'<polygon fill="white" stroke="(none|transparent)" points=', dark)
        assert 'fill="none"' in dark or 'fill="transparent"' in dark
        assert LINE in dark and DARK_HIDDEN in dark and LINE not in light
        assert render_schema_svg(info, use_icons=False, include_hidden=True, dark=False) == light


# ---------------------------------------------------------------------------
# network shapes (ported from tests/test_gui_schema_view.py::TestNetworkShapes)
# ---------------------------------------------------------------------------

class TestNetworkShapes:
    def test_a_cloud_network_is_drawn_as_the_cloud_icon(self):
        g = _graph(GATEWAY, use_icons=True, network_shapes={"core": "cloud"})
        core = _attrs(g, "core")
        assert params.cloud_icon_svg_file in core and "shape=none" in core and "labelloc=b" in core
        assert "fillcolor" not in core
        assert params.switch_icon_svg_file in _attrs(g, "lan")      # the other network keeps the switch icon

    def test_a_coloured_cloud_gets_a_filled_box_behind_it_like_a_switch(self):
        g = _graph(GATEWAY, use_icons=True, network_shapes={"core": "cloud"},
                   network_colors={"core": "pink", "lan": "lightyellow"})
        core, lan = _attrs(g, "core"), _attrs(g, "lan")
        assert params.cloud_icon_svg_file in core and "shape=box" in core and "fillcolor=pink" in core
        assert params.switch_icon_svg_file in lan and "shape=box" in lan and "fillcolor=lightyellow" in lan

    def test_without_icons_a_cloud_is_the_default_network_shape(self):
        g = _graph(GATEWAY, use_icons=False, network_shapes={"core": "cloud"})
        core = _attrs(g, "core")
        assert f"shape={params.default_network_shape}" in core and "image" not in core and "cloud" not in core
        assert "fillcolor=lightblue" in core

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_a_graphviz_shape_is_passed_through(self, use_icons):
        g = _graph(GATEWAY, use_icons=use_icons, network_shapes={"core": "hexagon"}, network_colors={"core": "red"})
        core = _attrs(g, "core")
        assert "shape=hexagon" in core and "image" not in core and "fillcolor=red" in core


# ---------------------------------------------------------------------------
# node order: the layout of neato depends on it
# ---------------------------------------------------------------------------

ORDERED = [_machine("zeta", ["lan"], bridged=True), _machine("alpha", ["lan", "dmz"]), _machine("mid", ["dmz"])]


class TestNodeOrder:
    def test_forward_is_the_networks_sorted_then_the_machines_of_the_topology_then_the_host(self):
        g = _graph(ORDERED, show_nat_network=True, nat_network_name="Internet")
        assert _node_order(g) == ["dmz", "lan", "zeta", "alpha", "mid", "Internet"]
        assert _edge_order(g) == ["zeta -- lan", "alpha -- lan", "alpha -- dmz", "mid -- dmz", "zeta -- Internet"]

    def test_exploded_host_nodes_follow_the_machines_sorted_by_name(self):
        more = ORDERED + [_machine("beta", ["dmz"], bridged=True)]
        g = _graph(more, show_nat_network=True, nat_network_name="Internet", host_network_exploded=True)
        assert _node_order(g) == ["dmz", "lan", "zeta", "alpha", "mid", "beta", "Internet__beta", "Internet__zeta"]

    def test_sort_machines_sorts_the_machine_nodes_only(self):
        """The order of the schema PDF of `sre export`: the links still follow the topology."""
        g = _graph(ORDERED, sort_machines=True, show_nat_network=True, nat_network_name="Internet")
        assert _node_order(g) == ["dmz", "lan", "alpha", "mid", "zeta", "Internet"]
        assert _edge_order(g) == _edge_order(_graph(ORDERED, show_nat_network=True, nat_network_name="Internet"))

    def test_reverse(self):
        g = _graph(ORDERED, reverse=True, show_nat_network=True, nat_network_name="Internet")
        assert _node_order(g) == ["Internet", "mid", "alpha", "zeta", "lan", "dmz"]
        assert _edge_order(g) == _edge_order(_graph(ORDERED))[:4] + ["zeta -- Internet"]

    def test_random_seed_is_a_reproducible_shuffle(self):
        expected = ["dmz", "lan", "zeta", "alpha", "mid"]
        random.Random(7).shuffle(expected)
        g = _graph(ORDERED, random_seed=7)
        assert _node_order(g) == expected
        assert _graph(ORDERED, random_seed=7).source == g.source
        assert _graph(ORDERED, random_seed=8).source != g.source

    def test_reverse_wins_over_the_seed(self):
        assert _graph(ORDERED, reverse=True, random_seed=7).source == _graph(ORDERED, reverse=True).source


# ---------------------------------------------------------------------------
# the icon files graphviz embeds
# ---------------------------------------------------------------------------

class TestIconMapping:
    def test_icon_maps_every_icon_file_once(self):
        calls = []

        def icon(path):
            calls.append(path)
            return path + ".png"

        machines = GATEWAY + [_machine("pc", ["lan"], allow_connection=False), _machine("r", ["lan"], color="red")]
        g = build_graph(topology_from_info({"machines": machines, "network_shapes": {"core": "cloud"}}), icon=icon)
        assert params.cloud_icon_svg_file + ".png" in _attrs(g, "core")
        assert params.switch_icon_svg_file + ".png" in _attrs(g, "lan")
        assert params.machine_icon_svg_file + ".png" in _attrs(g, "gw")
        assert params.machine_icon_svg_file + ".png" in _attrs(g, "r")
        assert params.machine_forbidden_icon_svg_file + ".png" in _attrs(g, "pc")
        assert sorted(calls) == sorted({params.cloud_icon_svg_file, params.switch_icon_svg_file,
                                        params.machine_icon_svg_file, params.machine_forbidden_icon_svg_file})
        assert ".svg " not in g.source and not g.source.endswith(".svg")

    def test_icon_is_not_called_for_shapes(self):
        calls = []
        build_graph(topology_from_info({"machines": GATEWAY, "network_shapes": {"core": "cloud"}}),
                    use_icons=False, icon=calls.append)
        assert calls == []


# ---------------------------------------------------------------------------
# the two adapters give the same topology
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class MockData(Data0):
    x: int = 0


RUNNING_LAB = '20260101000000@@@test/mylab@@@user'


class LabScheme(NetScheme0):
    """A gateway between a coloured lan, a cloud and a hexagon, a closed pink server, a hidden
    probe on the lan and on a network of its own, a hidden bridged machine (like test_export)."""

    def __init__(self):
        super().__init__(data=MockData(), running_lab_name=RUNNING_LAB)
        self.lan = Network(name='lan', color='lightyellow')
        self.core = Network(name='core', shape='cloud')
        self.hexa = Network(name='hexa', shape='hexagon', color='pink')
        self.hidden_net = Network(name='hidden_net')
        self.gw = Machine(name='gw', bridged=True)
        self.srv = Machine(name='srv', allow_connection=False, color='pink', shape='box')
        self.probe = Machine(name='probe', hidden=True, allow_connection=False)
        self.probe2 = Machine(name='probe2', hidden=True, bridged=True)
        self.alpha = Machine(name='alpha')
        NetAdapter(machine=self.gw, network=self.lan, interface=0)
        NetAdapter(machine=self.gw, network=self.core, interface=1)
        NetAdapter(machine=self.gw, network=self.hexa, interface=2)
        NetAdapter(machine=self.srv, network=self.hexa, interface=0)
        NetAdapter(machine=self.probe, network=self.lan, interface=0)
        NetAdapter(machine=self.probe, network=self.hidden_net, interface=1)
        NetAdapter(machine=self.probe2, network=self.hidden_net, interface=0)
        NetAdapter(machine=self.alpha, network=self.lan, interface=0)


OPTIONS = dict(show_nat_network=True, nat_network_name="Internet", nat_network_color="cyan",
               host_network_exploded=True, host_network_edge_relative_length=0.5,
               schema_splines="spline", schema_overlap="scale")


def _info_of(scheme, debug_project=False) -> dict:
    """The info.json dict of *scheme* as Grade0.save_lab_info() writes it (the hidden machines
    listed for a debug project only)."""
    machines = [m for m in scheme.get_machines() if debug_project or not m.hidden]
    info_machines = [
        InfoMachine(name=m.name, status="running", hidden=m.hidden, bridged=m.bridged, ports=m.ports,
                    allow_connection=m.allow_connection, color=m.color or "", shape=m.shape or "",
                    interfaces=[InfoInterface(network=net.name, interface_name=f"eth{a.interface}")
                                for net, a in m.net_adapters.items()])
        for m in machines]
    return {"lab_name": "test/mylab", "machines": [asdict(m) for m in info_machines],
            "network_colors": {net.name: net.color for m in machines for net in m.net_adapters if net.color},
            "network_shapes": {net.name: net.shape for m in machines for net in m.net_adapters if net.shape},
            **OPTIONS}


class TestAdapters:
    def test_the_same_topology_from_a_debug_info_and_from_the_net_scheme(self):
        scheme = LabScheme()
        assert topology_from_info(_info_of(scheme, debug_project=True)) == topology_from_net_scheme(scheme, **OPTIONS)

    def test_machines_of_the_net_scheme(self):
        topo = topology_from_net_scheme(LabScheme())
        assert [m.name for m in topo.machines] == ["gw", "srv", "probe", "probe2", "alpha"]
        assert topo.machines[0] == SchemaMachine("gw", allow_connection=True, hidden=False, bridged=True,
                                                 color="", shape="",
                                                 interfaces=[("lan", "eth0"), ("core", "eth1"), ("hexa", "eth2")])
        assert topo.machines[1] == SchemaMachine("srv", allow_connection=False, color="pink", shape="box",
                                                 interfaces=[("hexa", "eth0")])
        assert topo.machines[2].hidden and not topo.machines[2].allow_connection
        assert topo.network_colors == {"lan": "lightyellow", "hexa": "pink"}
        assert topo.network_shapes == {"core": "cloud", "hexa": "hexagon"}
        assert not topo.show_nat_network and topo.nat_network_name == ''

    def test_topology_from_info_defaults(self):
        topo = topology_from_info({"machines": [{"name": "m1", "interfaces": [{"network": "lan", "interface_name": "eth0"}]}]})
        assert topo.machines == [SchemaMachine("m1", allow_connection=False, interfaces=[("lan", "eth0")])]
        assert topo == SchemaTopology(machines=topo.machines)
        assert topology_from_info({}).machines == []

    @pytest.mark.parametrize("use_icons", [False, True])
    @pytest.mark.parametrize("include_hidden", [False, True])
    def test_the_same_graph_from_the_info_and_from_the_net_scheme(self, use_icons, include_hidden):
        """The schema a student sees (info.json) is the schema of the lab (the export's twin)."""
        scheme = LabScheme()
        from_info = build_graph(topology_from_info(_info_of(scheme, debug_project=include_hidden)),
                                use_icons=use_icons, include_hidden=include_hidden, random_seed=3)
        from_scheme = build_graph(topology_from_net_scheme(scheme, **OPTIONS),
                                  use_icons=use_icons, include_hidden=include_hidden, random_seed=3)
        assert from_info.source == from_scheme.source
        assert _mentions(from_info, "probe") == include_hidden

    def test_export_sorts_the_machine_nodes(self):
        from SRE.command.export import _build_schema_graph
        scheme = LabScheme()
        g = _build_schema_graph(scheme, True, True, False, None, "+40", icon=lambda p: p + ".png", **OPTIONS)
        assert _node_order(g) == ["core", "hexa", "lan", "alpha", "gw", "srv", "Internet__gw"]
        assert _edge_order(g) == ["gw -- lan", "gw -- core", "gw -- hexa", "srv -- hexa", "alpha -- lan",
                                  "gw -- Internet__gw"]
        assert 'sep="+40"' in g.source and "splines=spline" in g.source and g.format == "pdf"
        assert params.cloud_icon_svg_file + ".png" in _attrs(g, "core")
        assert g.source == build_graph(topology_from_net_scheme(scheme, **OPTIONS), sep_pos=4,
                                       sort_machines=True, icon=lambda p: p + ".png").source


# ---------------------------------------------------------------------------
# a cable-hub: a hub drawn as one line between its two machines
# ---------------------------------------------------------------------------

# two routers on the cable-hub 'wan' a hidden probe listens on, a client behind each on a plain hub
CABLE = [_machine("pc1", ["lan1"]), _machine("r1", ["lan1", "wan"]), _machine("r2", ["wan", "lan2"]),
         _machine("pc2", ["lan2"]), _machine("probe", ["wan"], hidden=True, allow_connection=False)]
CABLE_VISIBLE = CABLE[:4]
CABLE_LINE = "label=<<B><U>wan</U></B>> headlabel=eth0 taillabel=eth1 weight=2"       # r1 (eth1) -- r2 (eth0)


def _colored(color: str, line: str = "black") -> str:
    """The attributes of the cable r1 -- r2 in *color*: the colour between two lines of *line*."""
    return (f'label=<<B><U>wan</U></B>> color="{line}:{color}:{color}:{line}" headlabel=eth0 penwidth=1.5 '
            f'taillabel=eth1 weight=2')


def _cable(machines=None, **kwargs):
    """The graph of *machines* (CABLE by default) with 'wan' declared a cable-hub."""
    return _graph(CABLE if machines is None else machines, cable_networks=["wan"], **kwargs)


def _exact(g, head: str) -> str:
    """The attributes of a statement, whole (``_attrs`` keeps the end of the line)."""
    return _attrs(g, head).strip().removesuffix("]")


def _statements(g) -> list:
    """What each node or edge statement of the DOT source is about: `wan`, `r1 -- wan`."""
    return [m.group(1) for line in g.body for m in [re.match(r"\t(\w+(?: -- \w+)?) \[", line)] if m]


def _drawn(g, name: str) -> bool:
    """Whether *name* is a node of the graph or an end of one of its links (the name of a cable,
    written on its line, is neither)."""
    return any(name in statement.split(" -- ") for statement in _statements(g))


def _plain(g) -> tuple[dict, list]:
    """The layout neato makes of *g* (its ``plain`` output): ``{node: (x, y)}`` and, per link,
    ``(tail, head, label, (x, y) of the label or None)``."""
    nodes, edges = {}, []
    for line in g.pipe(format="plain").decode().splitlines():
        words = shlex.split(line)
        if words[0] == "node":
            nodes[words[1]] = (float(words[2]), float(words[3]))
        elif words[0] == "edge":
            rest = words[4 + 2 * int(words[3]):]          # after the points of the spline
            labelled = len(rest) == 5                    # label x y style color
            edges.append((words[1], words[2], rest[0] if labelled else None,
                          (float(rest[1]), float(rest[2])) if labelled else None))
    return nodes, edges


class CableLabScheme(NetScheme0):
    _machine_specs = {'pc1': {}, 'r1': {}, 'r2': {}, 'probe': {'hidden': True}}
    _network_specs = {'wan': {'mode': 'cable-hub', 'color': 'blue'}, 'lan1': {'color': 'lightyellow'}}
    _topology = {'lan1': ['pc1', 'r1'], 'wan': ['r1', 'r2', 'probe']}

    def __init__(self):
        super().__init__(data=MockData(), running_lab_name=RUNNING_LAB)


class TestCableHub:
    def test_the_key_of_info_json(self):
        assert params.info_cable_networks_keyword == "cable_networks"
        assert topology_from_info({"machines": CABLE, "cable_networks": ["wan"]}).cable_networks == {"wan"}
        for nothing in ({}, {"cable_networks": []}, {"cable_networks": None}):
            assert topology_from_info({"machines": CABLE, **nothing}).cable_networks == set()

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_one_line_between_the_two_machines_and_no_node(self, use_icons):
        g = _cable(use_icons=use_icons)
        assert not _drawn(g, "wan") and not _mentions(g, "probe")
        # the name of the network is written on its line, and nowhere else
        assert _exact(g, "r1 -- r2") == CABLE_LINE
        assert [line for line in g.body if re.search(r"(?<!\w)wan(?!\w)", line)] == [f"\tr1 -- r2 [{CABLE_LINE}]\n"]
        assert _node_order(g) == ["lan1", "lan2", "pc1", "r1", "r2", "pc2"]
        assert _edge_order(g) == ["pc1 -- lan1", "r1 -- lan1", "r1 -- r2", "r2 -- lan2", "pc2 -- lan2"]

    @pytest.mark.parametrize("use_icons", [False, True])
    @pytest.mark.parametrize("dark", [False, True])
    def test_nothing_else_of_the_drawing_moves(self, use_icons, dark):
        """Against the same machines on a plain hub: the node of the hub and its two links go,
        the line comes, every other statement is the same."""
        hub = _graph(CABLE, use_icons=use_icons, dark=dark)
        cable = _cable(use_icons=use_icons, dark=dark)
        gone = [line for line in hub.body if line not in cable.body]
        come = [line for line in cable.body if line not in hub.body]
        assert [re.match(r"\t(\w+(?: -- \w+)?) \[", line).group(1) for line in gone] == ["wan", "r1 -- wan", "r2 -- wan"]
        assert come == [f"\tr1 -- r2 [{CABLE_LINE}]\n"]
        assert [line for line in hub.body if line not in gone] == [line for line in cable.body if line not in come]

    @pytest.mark.parametrize("use_icons", [False, True])
    @pytest.mark.parametrize("include_hidden", [False, True])
    @pytest.mark.parametrize("names", [[], None, ["elsewhere"], ["lan"]])
    def test_without_a_cable_hub_the_source_is_the_one_of_before(self, use_icons, include_hidden, names):
        """No cable-hub, or one among networks nobody shown is on: byte for byte the same source.
        (MACHINES has a lan with one visible machine: a cable-hub without its two ends.)"""
        for machines in (CABLE, GATEWAY):
            before = build_graph(SchemaTopology(machines=topology_from_info({"machines": machines}).machines),
                                 use_icons=use_icons, include_hidden=include_hidden)
            if names == ["lan"] and machines is CABLE:
                continue
            g = _graph(machines, cable_networks=names, use_icons=use_icons, include_hidden=include_hidden)
            assert g.source == before.source

    def test_the_colour_of_the_network_is_the_core_of_the_cable(self):
        """Between two thin lines of the colour of the links: the colours of the labs are light
        ones, and a line of lightyellow alone is not seen on a white page."""
        g = _cable(network_colors={"wan": "blue", "lan1": "lightyellow"})
        assert _exact(g, "r1 -- r2") == _colored("blue")
        assert _exact(_cable(network_colors={"wan": "lightyellow"}), "r1 -- r2") == _colored("lightyellow")
        # without a colour: one line, as a link to a network
        assert _exact(_cable(), "r1 -- r2") == CABLE_LINE
        assert "fillcolor=lightyellow" in _attrs(g, "lan1")
        assert HIDDEN_COLOR not in g.source

    def test_the_shape_of_the_network_has_nothing_to_draw(self):
        g = _cable(network_shapes={"wan": "hexagon"})
        assert g.source == _cable().source and "hexagon" not in g.source

    @pytest.mark.parametrize("use_icons", [False, True])
    def test_full_schema_draws_the_hub_a_hidden_machine_is_on(self, use_icons):
        g = _cable(use_icons=use_icons, include_hidden=True)
        assert "r1 -- r2" not in _edge_order(g)
        assert _edge_order(g) == ["pc1 -- lan1", "r1 -- lan1", "r1 -- wan", "r2 -- wan", "r2 -- lan2",
                                  "pc2 -- lan2", "probe -- wan"]
        # the hub and what is plugged into it by the grading are what the students do not know of
        assert _red_label(g, "wan") and _red_label(g, "probe") and _red_line(g, "probe -- wan")
        for link in ("r1 -- wan", "r2 -- wan"):
            assert _exact(g, link) in ("taillabel=eth1 weight=2", "taillabel=eth0 weight=2")
        assert not _red_label(g, "lan1") and not _red_label(g, "r1")
        # but for its red name the hub is drawn as the hub of a plain network, and so is the rest
        hub = _graph(CABLE, use_icons=use_icons, include_hidden=True)
        assert _exact(g, "wan").replace(f" fontcolor={HIDDEN_COLOR}", "") == _exact(hub, "wan")
        assert [line for line in g.body if not line.startswith("\twan [")] == \
               [line for line in hub.body if not line.startswith("\twan [")]

    def test_full_schema_with_the_hidden_machines_elsewhere_draws_the_line(self):
        machines = CABLE_VISIBLE + [_machine("probe", ["lan1", "back"], hidden=True)]
        g = _cable(machines, include_hidden=True)
        assert _exact(g, "r1 -- r2") == CABLE_LINE and not _drawn(g, "wan")
        assert _red_line(g, "probe -- lan1") and _red_label(g, "back") and not _red_label(g, "lan1")

    def test_the_schema_of_a_debug_project_draws_the_line(self):
        """Its info.json lists the hidden machines; the Schema tab (and the PDF) leave them out."""
        assert _cable(include_hidden=False).source == _cable(CABLE_VISIBLE).source
        assert _cable(CABLE_VISIBLE, include_hidden=True).source == _cable(CABLE_VISIBLE).source

    @pytest.mark.parametrize("machines", [
        [_machine("pc1", ["lan1"]), _machine("r1", ["lan1", "wan"])],                # one end
        CABLE_VISIBLE + [_machine("r3", ["wan"])],                                  # three
        [_machine("r1", ["wan", "wan"])],                                           # one machine twice
    ], ids=["one end", "three ends", "one machine twice"])
    @pytest.mark.parametrize("include_hidden", [False, True])
    def test_a_cable_hub_without_its_two_ends_is_drawn_as_the_hub(self, machines, include_hidden):
        g = _cable(machines, include_hidden=include_hidden)
        assert "wan" in _node_order(g) and not _red_label(g, "wan")
        assert g.source == _graph(machines, include_hidden=include_hidden).source

    def test_dark(self):
        g = _cable(dark=True)
        assert _exact(g, "r1 -- r2") == CABLE_LINE and not _drawn(g, "wan")
        dark_line = theme_colors.COLORS[theme_colors.SCHEMA_LINE].dark
        # the name of the cable is written in the light colour of every label of a link
        assert f"\tedge [color={_quoted(dark_line)} fontcolor={_quoted(dark_line)}]" in g.source
        assert "fontcolor" not in _attrs(g, "r1 -- r2")
        assert _exact(_cable(dark=True, network_colors={"wan": "blue"}), "r1 -- r2") == _colored("blue", dark_line)
        full = _cable(dark=True, include_hidden=True, use_icons=True)
        assert f"fontcolor={_quoted(DARK_HIDDEN)}" in _attrs(full, "wan")
        assert f"color={_quoted(DARK_HIDDEN)}" in _attrs(full, "probe -- wan")
        assert DARK_HIDDEN not in _attrs(full, "r1 -- wan")

    def test_the_tail_is_the_first_machine_of_the_topology(self):
        """Whatever the order of the nodes, the line is the same statement (the layout of neato
        follows the node order, not the labels of the ends)."""
        machines = [CABLE[2], CABLE[1], CABLE[0], CABLE[3]]       # r2 before r1
        line = "label=<<B><U>wan</U></B>> headlabel=eth1 taillabel=eth0 weight=2"
        for kwargs in ({}, {"sort_machines": True}, {"reverse": True}, {"random_seed": 7}):
            g = _cable(machines, **kwargs)
            assert _exact(g, "r2 -- r1") == line, kwargs
            assert "r1 -- r2" not in _edge_order(g)

    def test_two_cables_between_the_same_machines(self):
        machines = [_machine("r1", ["wan", "back"]), _machine("r2", ["back", "wan"])]
        g = _graph(machines, cable_networks=["wan", "back"])
        assert _node_order(g) == ["r1", "r2"]
        assert [line.strip() for line in g.body if " -- " in line] == [
            "r1 -- r2 [label=<<B><U>wan</U></B>> headlabel=eth1 taillabel=eth0 weight=2]",
            "r1 -- r2 [label=<<B><U>back</U></B>> headlabel=eth0 taillabel=eth1 weight=2]"]

    def test_a_bridged_end_keeps_its_host_network_link(self):
        machines = [_machine("r1", ["wan"], bridged=True), _machine("r2", ["wan"])]
        g = _cable(machines, show_nat_network=True, nat_network_name="Internet")
        assert _statements(g) == ["r1", "r2", "Internet", "r1 -- r2", "r1 -- Internet"]

    def test_the_net_scheme_names_its_cable_hubs(self):
        topo = topology_from_net_scheme(CableLabScheme())
        assert topo.cable_networks == {"wan"}
        assert topo.network_colors == {"wan": "blue", "lan1": "lightyellow"}
        assert topology_from_net_scheme(LabScheme()).cable_networks == set()

    @pytest.mark.parametrize("use_icons", [False, True])
    @pytest.mark.parametrize("include_hidden", [False, True])
    def test_the_same_graph_from_the_info_and_from_the_net_scheme(self, use_icons, include_hidden):
        scheme = CableLabScheme()
        info = {**_info_of(scheme, debug_project=include_hidden), params.info_cable_networks_keyword: ["wan"]}
        if include_hidden:
            assert topology_from_info(info) == topology_from_net_scheme(scheme, **OPTIONS)
        from_info = build_graph(topology_from_info(info), use_icons=use_icons, include_hidden=include_hidden)
        from_scheme = build_graph(topology_from_net_scheme(scheme, **OPTIONS), use_icons=use_icons,
                                  include_hidden=include_hidden)
        assert from_info.source == from_scheme.source
        assert ("r1 -- r2" in _edge_order(from_info)) == (not include_hidden)
        assert ("wan" in _node_order(from_info)) == include_hidden

    def test_the_export_draws_the_line(self):
        from SRE.command.export import _build_schema_graph
        g = _build_schema_graph(CableLabScheme(), True, True, False, None, "+30", icon=lambda p: p + ".png")
        assert _statements(g) == ["lan1", "pc1", "r1", "r2", "pc1 -- lan1", "r1 -- lan1", "r1 -- r2"]
        assert _exact(g, "r1 -- r2") == _colored("blue")

    @NEEDS_NEATO
    def test_rendered(self):
        info = {"machines": CABLE, params.info_cable_networks_keyword: ["wan"]}
        svg = render_schema_svg(info, use_icons=False)
        assert "<title>r1&#45;&#45;r2</title>" in svg and "<title>wan</title>" not in svg and "probe" not in svg
        assert svg.count(">eth0<") == 4 and svg.count(">eth1<") == 2      # an interface name at each end
        # the name of the network on the line, in bold
        assert svg.count(">wan<") == 1 and svg.count("wan") == 1
        assert re.search(r'<text [^>]*font-weight="bold"[^>]*>wan</text>', svg)
        full = render_schema_svg(info, use_icons=False, include_hidden=True)
        assert "<title>wan</title>" in full and "<title>probe&#45;&#45;wan</title>" in full
        assert "r1&#45;&#45;r2" not in full and HIDDEN_COLOR in full
        assert render_schema_pdf(info, use_icons=False).startswith(b"%PDF")

    @NEEDS_NEATO
    @pytest.mark.parametrize("use_icons", [False, True])
    @pytest.mark.parametrize("dark", [False, True])
    def test_the_name_is_near_the_middle_of_the_line(self, use_icons, dark):
        """neato writes the name of a cable near the middle of its line (within the circle whose
        diameter joins the two machines), and lays the nodes out as it does without the name."""
        machines = [_machine("pc1", ["lan1"]), _machine("r1", ["lan1", "wan", "back"]),
                    _machine("r2", ["wan", "lan2", "back"]), _machine("pc2", ["lan2"]),
                    _machine("r3", ["far"]), _machine("r4", ["far"])]
        g = _graph(machines, cable_networks=["wan", "back", "far"], use_icons=use_icons, dark=dark)
        nodes, edges = _plain(g)
        # the HTML of the label, as graphviz writes it there: <B><U>wan</U></B> (16.1), with <...> around (2.42)
        names = sorted((re.sub(r"</?[BU]>", "", label).strip("<>"), tail, head) for tail, head, label, _point in edges
                       if label)
        assert names == [("back", "r1", "r2"), ("far", "r3", "r4"), ("wan", "r1", "r2")]
        for tail, head, label, point in edges:
            if label is None:
                continue
            (x1, y1), (x2, y2) = nodes[tail], nodes[head]
            middle, radius = ((x1 + x2) / 2, (y1 + y2) / 2), ((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5 / 2
            assert ((point[0] - middle[0]) ** 2 + (point[1] - middle[1]) ** 2) ** 0.5 < radius, (label, nodes, point)
        unnamed = g.copy()
        unnamed.body = [re.sub(r"label=<<B><U>\w+</U></B>> ", "", line) for line in g.body]
        assert unnamed.source != g.source and "<B>" not in "".join(l for l in unnamed.body if " -- " in l)
        assert _plain(unnamed)[0] == nodes


# ---------------------------------------------------------------------------
# the names of the networks: bold and underlined, a machine's bold only
# ---------------------------------------------------------------------------

# two cables (wan, back) and three networks drawn as nodes
NAMED = [_machine("pc1", ["lan1"]), _machine("r1", ["lan1", "wan", "back"]), _machine("r2", ["wan", "back", "lan2"]),
         _machine("pc2", ["lan2", "dmz"]), _machine("srv", ["dmz"])]
UNDERLINED_TEXT = re.compile(r'<text [^>]*text-decoration="underline"[^>]*>([^<]*)</text>')


def _without_underline(g):
    """A copy of the graph *g* whose labels are not underlined."""
    plain = g.copy()
    plain.body = [line.replace("<U>", "").replace("</U>", "") for line in g.body]
    return plain


class TestNetworkNames:
    """The user's way of telling a network from a machine on a schema: the name of a network is
    underlined (bold, like every name), wherever and however it is drawn."""

    def test_the_label(self):
        assert network_label("lan") == "<<B> <U>lan</U> </B>>"     # the spaces around the name not underlined

    @pytest.mark.parametrize("use_icons", [False, True])
    @pytest.mark.parametrize("shape", [None, "hexagon", "cloud"])
    @pytest.mark.parametrize("dark", [False, True])
    def test_every_kind_of_network_node(self, use_icons, shape, dark):
        """The ellipse, the switch icon, a shape of the lab, the cloud (an icon, or the ellipse
        without icons)."""
        g = _graph(NAMED, network_shapes={"lan1": shape} if shape else {}, cable_networks=["wan", "back"],
                   use_icons=use_icons, dark=dark)
        for net in ("lan1", "lan2", "dmz"):
            assert f"label={network_label(net)}" in _attrs(g, net)
        for machine in ("pc1", "r1", "r2", "pc2", "srv"):
            assert f"label=<<B> {machine} </B>>" in _attrs(g, machine)
        cables = [line for line in g.body if line.startswith("\tr1 -- r2 [")]
        assert [re.search(r"label=(<<.*?>>) ", line).group(1) for line in cables] == [
            "<<B><U>wan</U></B>>", "<<B><U>back</U></B>>"]

    def test_the_networks_of_the_full_schema(self):
        """A network only hidden machines use and a cable-hub a hidden machine is on: underlined, in red."""
        g = _graph(MACHINES, include_hidden=True)
        assert f"label={network_label('hidden_net')}" in _attrs(g, "hidden_net") and _red_label(g, "hidden_net")
        assert "<U>" not in _attrs(g, "probe")
        hub = _cable(include_hidden=True)
        assert f"label={network_label('wan')}" in _attrs(hub, "wan") and _red_label(hub, "wan")

    @pytest.mark.parametrize("exploded", [False, True])
    def test_not_the_host_network(self, exploded):
        """The user's choice: the host network node keeps its name as it was."""
        g = _graph(BRIDGED, show_nat_network=True, nat_network_name="Internet", host_network_exploded=exploded)
        hosts = [line for line in g.body if line.startswith("\tInternet")]
        assert hosts and all("<<B> Internet </B>>" in line and "<U>" not in line for line in hosts)
        assert f"label={network_label('lan')}" in _attrs(g, "lan")

    def test_nothing_else_moves(self):
        """Against the same graph without underline: only the labels of the networks differ."""
        for kwargs in ({}, {"use_icons": False}, {"dark": True}, {"include_hidden": True}):
            g = _graph(NAMED + MACHINES, cable_networks=["wan", "back"], **kwargs)
            changed = [line for line in g.body if line not in _without_underline(g).body]
            assert {re.match(r"\t(\w+(?: -- \w+)?) \[", line).group(1) for line in changed} == {
                "lan1", "lan2", "dmz", "lan", "r1 -- r2"} | ({"hidden_net"} if kwargs.get("include_hidden") else set())

    @NEEDS_NEATO
    @pytest.mark.parametrize("use_icons", [False, True])
    def test_the_underline_moves_no_node(self, use_icons):
        g = _graph(NAMED, cable_networks=["wan", "back"], use_icons=use_icons)
        assert _plain(_without_underline(g))[0] == _plain(g)[0]

    @NEEDS_NEATO
    @pytest.mark.parametrize("use_icons", [False, True])
    def test_rendered(self, use_icons):
        """The SVG of a browser: the names of the networks alone are underlined.  Graphviz's own
        PNG and PDF (cairo) draw the underline: the image differs from the one without it."""
        info = {"machines": NAMED, params.info_cable_networks_keyword: ["wan", "back"], "show_nat_network": True,
                "nat_network_name": "Internet"}
        info["machines"] = [dict(m, bridged=m["name"] == "srv") for m in NAMED]
        svg = render_schema_svg(info, use_icons=use_icons)
        assert sorted(UNDERLINED_TEXT.findall(svg)) == ["back", "dmz", "lan1", "lan2", "wan"]
        g = _graph(NAMED, cable_networks=["wan", "back"], use_icons=False)
        assert g.pipe(format="png") != _without_underline(g).pipe(format="png")


# ---------------------------------------------------------------------------
# the icons of the SVG for a browser
# ---------------------------------------------------------------------------

SVG_ICON = b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>'


class TestInlineIcons:
    @pytest.fixture
    def icons(self, tmp_path):
        paths = []
        for name in ("machine.svg", "switch.svg"):
            (tmp_path / name).write_bytes(SVG_ICON)
            paths.append(str(tmp_path / name))
        return paths

    def test_svg_file_to_data_uri(self, icons):
        uri = svg_file_to_data_uri(icons[0])
        assert uri.startswith("data:image/svg+xml;base64,")
        assert base64.b64decode(uri.split(",", 1)[1]) == SVG_ICON
        assert svg_file_to_data_uri(icons[0] + ".missing") is None

    def test_inline_icons_leaves_no_file_path(self, icons):
        machine, switch = icons
        svg = (f'<image xlink:href="{machine}" width="47px"/>\n<image xlink:href="{machine}"/>\n'
               f'<image href="{switch}"/>')
        out = inline_icons(svg, svg_file_to_data_uri)
        assert ".svg" not in out and out.count("data:image/svg+xml;base64,") == 3
        assert out.count(f'xlink:href="{svg_file_to_data_uri(machine)}"') == 2
        assert f'href="{svg_file_to_data_uri(switch)}"' in out

    def test_converter_called_once_per_path_and_fallback_to_the_path(self, icons):
        machine, switch = icons
        calls = []

        def to_data_uri(path):
            calls.append(path)
            return "data:image/png;base64,QUJD" if path == machine else None

        svg = f'<image xlink:href="{machine}"/><image xlink:href="{machine}"/><image xlink:href="{switch}"/>'
        out = inline_icons(svg, to_data_uri)
        assert calls == [machine, switch]
        assert out == (f'<image xlink:href="data:image/png;base64,QUJD"/><image xlink:href="data:image/png;base64,QUJD"/>'
                       f'<image xlink:href="{switch}"/>')

    def test_other_references_untouched(self):
        svg = '<image xlink:href="data:image/png;base64,QUJD"/><a href="http://x/y.png">x</a>'
        assert inline_icons(svg, lambda path: pytest.fail(path)) == svg


class TestParseOrder:
    def test_orders(self):
        assert parse_order("forward") == (False, None)
        assert parse_order("reverse") == (True, None)
        assert parse_order("random:12") == (False, 12)
        assert parse_order("random:0") == (False, 0)

    @pytest.mark.parametrize("order", ["", "random", "random:", "random:-1", "random:x", "sideways", "Forward"])
    def test_invalid_order(self, order):
        with pytest.raises(ValueError):
            parse_order(order)


# ---------------------------------------------------------------------------
# rendering (neato)
# ---------------------------------------------------------------------------

@NEEDS_NEATO
class TestRenderSchemaSvg:
    @pytest.fixture
    def repo_icons(self, monkeypatch):
        """The icons of the repository: params may point to an install dir that does not exist."""
        monkeypatch.setattr(params, "network_shape_icons", {"cloud": GRAPHICS + '/cloud.svg'})
        monkeypatch.setattr(params, "switch_icon_svg_file", GRAPHICS + '/switch.svg')
        monkeypatch.setattr(params, "machine_icon_svg_file", GRAPHICS + '/machine.svg')
        monkeypatch.setattr(params, "machine_forbidden_icon_svg_file", GRAPHICS + '/machine-forbidden.svg')

    def test_svg_of_the_schema_and_of_the_full_schema(self):
        info = {"machines": MACHINES}
        svg = render_schema_svg(info, use_icons=False)
        assert "<svg" in svg and "m1" in svg and "probe" not in svg
        full = render_schema_svg(info, use_icons=False, include_hidden=True)
        assert "probe" in full and "hidden_net" in full and HIDDEN_COLOR in full

    def test_icons_are_inlined_for_a_browser(self, repo_icons):
        machines = GATEWAY + [_machine("pc", ["lan"], allow_connection=False)]
        svg = render_schema_svg({"machines": machines, "network_shapes": {"core": "cloud"}})
        assert svg.count("data:image/svg+xml;base64,") == 4  # gw, pc, lan and core: four icons
        assert ".svg\"" not in svg and "cloud.svg" not in svg
        svg = render_schema_svg({"machines": machines}, to_data_uri=lambda path: "data:image/png;base64,QUJD")
        assert svg.count("data:image/png;base64,QUJD") == 4  # core is a switch icon without its shape

    def test_options(self):
        info = {"machines": ORDERED}
        assert render_schema_svg(info, order="random:5", curved=False, sep_pos=1, use_icons=False)
        assert render_schema_svg(info, order="reverse", use_icons=False) != render_schema_svg(info, use_icons=False)
        with pytest.raises(ValueError):
            render_schema_svg(info, order="random")


# ---------------------------------------------------------------------------
# the schema PDF (the Export Schema to PDF button of the web front-end)
# ---------------------------------------------------------------------------

_SVG_TO_PNG_TOOLS = ("rsvg-convert", "inkscape", "convert")  # what svg_file_to_png() tries, in this order
NEEDS_SVG_TO_PNG = pytest.mark.skipif(not any(shutil.which(tool) for tool in _SVG_TO_PNG_TOOLS),
                                      reason=f"none of {', '.join(_SVG_TO_PNG_TOOLS)} is installed")


class TestRenderSchemaPdf:
    def test_options_and_no_hidden_machines(self, monkeypatch):
        """The wiring: the options of render_schema_svg, never the hidden machines, PNG icons
        through to_png (an icon no tool converts is given to graphviz as it is)."""
        seen = {}

        class FakeGraph:
            def pipe(self, format):
                seen["format"] = format
                return b"%PDF-fake"

        def fake_build_graph(topo, **kwargs):
            seen["topo"] = topo
            seen.update(kwargs)
            return FakeGraph()

        monkeypatch.setattr(schema_graph, "build_graph", fake_build_graph)
        pdf = render_schema_pdf({"machines": GATEWAY + [_machine("spy", ["lan"], hidden=True)]}, curved=True,
                                sep_pos=7, order="random:5", use_icons=True, to_png=lambda svg_path, out_dir: None)
        assert pdf == b"%PDF-fake" and seen["format"] == "pdf" and seen["fmt"] == "pdf"
        assert seen["include_hidden"] is False and {m.name for m in seen["topo"].machines} >= {"gw", "spy"}
        assert seen["curved"] is True and seen["sep_pos"] == 7 and seen["use_icons"] is True
        assert seen["reverse"] is False and seen["random_seed"] == 5
        assert seen["icon"]("/x/cloud.svg") == "/x/cloud.svg"

    def test_bad_order(self):
        with pytest.raises(ValueError):
            render_schema_pdf({"machines": GATEWAY}, order="bogus")

    @NEEDS_NEATO
    def test_pdf_with_shapes(self):
        pdf = render_schema_pdf({"machines": GATEWAY}, use_icons=False, curved=False, sep_pos=2, order="reverse")
        assert pdf.startswith(b"%PDF")

    @NEEDS_NEATO
    @NEEDS_SVG_TO_PNG
    def test_icons_converted_once_per_file(self):
        converted = []

        def to_png(svg_path, out_dir):
            converted.append(svg_path)
            out = svg_file_to_png(svg_path, out_dir)
            assert out and out.endswith(".png") and Path(out).read_bytes().startswith(b"\x89PNG")
            return out

        pdf = render_schema_pdf({"machines": GATEWAY}, use_icons=True, to_png=to_png)
        assert pdf.startswith(b"%PDF")
        assert converted and len(converted) == len(set(converted)) and all(p.endswith(".svg") for p in converted)


class TestSvgFileToPng:
    @NEEDS_SVG_TO_PNG
    def test_converts(self, tmp_path):
        out = svg_file_to_png(str(Path(GRAPHICS) / "cloud.svg"), str(tmp_path))
        assert out == str(tmp_path / "cloud.png") and (tmp_path / "cloud.png").read_bytes().startswith(b"\x89PNG")

    def test_no_tool(self, tmp_path, monkeypatch):
        def no_tool(*args, **kwargs):
            raise FileNotFoundError(args[0][0])
        monkeypatch.setattr(schema_graph.subprocess, "run", no_tool)
        assert svg_file_to_png(str(Path(GRAPHICS) / "cloud.svg"), str(tmp_path)) is None
        assert not list(tmp_path.iterdir())
