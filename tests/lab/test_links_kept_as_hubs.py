"""The links between two machines that are hubs drawn as cables (``cable-hub``) on purpose.

A link between two machines is a ``cable``: each end sees the other one go down.  A few exercises need the
opposite, a cut the router at the other end must not see, so their links stay ``cable-hub``.  As a cable, such
a link would make the exercise show something else than its text says, with no error anywhere: this file says
which ones they are.  No Docker: the network schemes are built offline.
"""
import importlib.util
from pathlib import Path

import pytest

from SRE import params
from SRE.utils import generate_default_data, lab_module_as_srelab, offline_net_scheme

_LABS = Path(__file__).resolve().parents[2] / 'lab' / 'sre'

# lab -> its links with no hidden machine that stay hubs, and what their exercise shows
KEPT = {
    'rip.py': {'met_l12', 'met_l14'},                                           # the RIP timeout
    'bgp.py': {'lb'},                                                           # the hold time of the peer
    '_DRAFT_misc/sdwan.py': {'mpls2'},                                          # a failure in the operator's network
    '_DRAFT_misc/static_routing2.py': {'bak_c1', 'bak_c2'},                    # a cut beyond the router's link
    '_DRAFT_misc/static_routing3.py': {'bfd_c1', 'bfd_c2'},                    # the same, which BFD detects
}


def _networks(path):
    spec = importlib.util.spec_from_file_location(f'links_of_{path.stem}', path)
    module = importlib.util.module_from_spec(spec)
    with lab_module_as_srelab(module):
        spec.loader.exec_module(module)
        return list(offline_net_scheme(module, generate_default_data(module), path.stem).get_networks())


def _links_without_hidden_machine(path):
    """{network: mode} of the networks drawn as a cable that no hidden machine is plugged into."""
    return {net.name: net.mode for net in _networks(path)
            if net.is_cable() and not any(m.hidden for m in net.get_machines())}


@pytest.mark.parametrize('lab', sorted(KEPT))
def test_only_the_links_an_exercise_cuts_silently_are_hubs(lab):
    links = _links_without_hidden_machine(_LABS / lab)
    assert {name for name, mode in links.items() if mode == params.network_mode_cable_hub} == KEPT[lab]
    assert {mode for name, mode in links.items() if name not in KEPT[lab]} == {params.network_mode_cable}


def test_no_link_of_the_link_aggregation_lab_loses_its_carrier():
    """Its course says so, and a question is graded on it."""
    links = _links_without_hidden_machine(_LABS / '_DRAFT_misc' / 'lacp-lldp.py')
    assert links and set(links.values()) == {params.network_mode_cable_hub}


def test_the_rip_links_the_probe_listens_to_are_hubs():
    modes = {net.name: net.mode for net in _networks(_LABS / 'rip.py') if any(m.hidden for m in net.get_machines())}
    assert {'cvg_l12', 'met_l13', 'sec_l12', 'pas_lan1'} <= set(modes)
    assert params.network_mode_cable not in modes.values()
