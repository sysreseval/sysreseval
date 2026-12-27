"""lib/pacemaker.py and lib/cluster_probe.py: the files written, the documents read."""
import json
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import cluster_probe  # noqa: E402
import pacemaker as pm  # noqa: E402

MOCK = Path(__file__).resolve().parent / "mock_data" / "ha_cluster"


def config(resources=(), constraints=(), defaults=None, **properties):
    return pm.Config(pm.render_cib(properties, resources, constraints, defaults))


IP = pm.primitive("ip", "ocf:heartbeat:IPaddr2", {"ip": "192.0.2.10", "cidr_netmask": 24})
WEB = pm.primitive("web", "systemd:nginx", monitor="15s")


class TestCorosyncConf:
    def test_written_and_read_again(self):
        text = pm.render_corosync_conf("shop", [("n1", ["192.0.2.1", "198.51.100.1"]), ("n2", ["192.0.2.2", "198.51.100.2"])],
                                       totem={"token": 4000}, interface={"linknumber": 1}, quorum={"two_node": 1})
        conf = pm.parse_corosync_conf(text)
        assert pm.conf_nodes(conf) == {"n1": ["192.0.2.1", "198.51.100.1"], "n2": ["192.0.2.2", "198.51.100.2"]}
        assert conf.first("totem").options == {"version": "2", "cluster_name": "shop", "transport": "udpu", "token": "4000"}
        assert conf.first("totem").first("interface").options == {"linknumber": "1"}
        assert conf.first("quorum").options == {"provider": "corosync_votequorum", "two_node": "1"}
        assert [node.options["nodeid"] for node in conf.first("nodelist").all("node")] == ["1", "2"]

    def test_a_file_written_by_hand(self):
        conf = pm.parse_corosync_conf("# totem {\ntotem{\n token : 9\n token: 10\n}\n}\nnodelist {\n node {\n"
                                      "ring10_addr: b\nring2_addr: a\n }\n")
        assert conf.first("totem").options == {"token": "10"}
        # without a name, the node is known by its first address; the links in the order of their numbers
        assert pm.conf_nodes(conf) == {"a": ["a", "b"]}
        assert pm.parse_corosync_conf(None).first("quorum").first("device").options == {}


class TestTheFirstCib:
    def test_a_valid_document_with_unique_ids(self):
        text = pm.render_cib({"stonith-enabled": "false"}, [pm.group("site", IP, WEB, meta={"is-managed": "false"}),
                                                            pm.clone("all", pm.primitive("x", "ocf:pacemaker:Dummy"))],
                             [pm.ban("site", "o1"), pm.location("site", "o2", 50), pm.order("all", "site"),
                              pm.colocation("site", "all")], {"resource-stickiness": 100})
        root = ElementTree.fromstring(text)
        ids = [one.get("id") for one in root.iter() if one.get("id")]
        assert len(ids) == len(set(ids))
        assert [child.tag for child in root] == ["configuration", "status"]
        assert [child.tag for child in root[0]] == ["crm_config", "nodes", "resources", "constraints", "rsc_defaults"]
        web = root.find(".//primitive[@id='web']")
        assert (web.get("class"), web.get("provider"), web.get("type")) == ("systemd", None, "nginx")

    def test_values_are_escaped(self):
        text = pm.render_cib({}, [pm.primitive("a", "ocf:heartbeat:mariadb", {"password": '<&">'})])
        assert pm.Config(text).primitives["a"].params == {"password": '<&">'}


class TestValues:
    @pytest.mark.parametrize("text, value", [("INFINITY", pm.INFINITY), ("+INFINITY", pm.INFINITY), ("-infinity", -pm.INFINITY),
                                             ("50", 50), ("-5", -5), ("9999999", pm.INFINITY), ("x", 0), (None, 0)])
    def test_a_score(self, text, value):
        assert pm.score(text) == value

    @pytest.mark.parametrize("text, value", [("90", 90), ("90s", 90), ("2min", 120), ("2m", 120), ("500ms", 0.5), ("1h", 3600),
                                             ("PT2M", 120), ("PT1H1S", 3601), ("PT", None), ("soon", None), (None, None)])
    def test_a_duration(self, text, value):
        assert pm.seconds(text) == value

    def test_a_boolean(self):
        assert [pm.is_true(one) for one in ("true", "Yes", "1", "false", "0", None)] == [True] * 3 + [False] * 3
        assert pm.is_true(None, True) and not pm.is_true("false", True)


class TestTheConfiguration:
    def test_a_group_ties_and_orders_its_members(self):
        found = config([pm.group("site", IP, WEB)])
        assert found.together("ip", "web") and found.together("web", "ip")
        assert found.ordered("ip", "web") and not found.ordered("web", "ip")

    def test_two_constraints_say_the_same_thing(self):
        found = config([IP, WEB], [pm.colocation("web", "ip"), pm.order("ip", "web")])
        assert found.together("ip", "web") and found.ordered("ip", "web") and not found.ordered("web", "ip")

    def test_a_weak_colocation_and_a_missing_order_do_not(self):
        found = config([IP, WEB], [pm.colocation("web", "ip", 100)])
        assert not found.together("ip", "web") and not found.ordered("ip", "web")
        assert not config([IP, WEB], [pm.colocation("web", "ip", -pm.INFINITY)]).together("ip", "web")

    @pytest.mark.parametrize("kind, waits", [('kind="Mandatory"', True), ("", True), ('kind="Optional"', False),
                                             ('kind="Serialize"', False), ('score="0"', False), ('score="INFINITY"', True)])
    def test_the_kinds_of_an_order(self, kind, waits):
        text = f'<rsc_order id="o" first="ip" then="web" {kind}/>'
        assert config([IP, WEB], [text]).ordered("ip", "web") is waits

    def test_resource_sets(self):
        order = ('<rsc_order id="o"><resource_set id="s1"><resource_ref id="ip"/><resource_ref id="web"/></resource_set>'
                 '</rsc_order>')
        both = ('<rsc_colocation id="c" score="INFINITY"><resource_set id="s2"><resource_ref id="ip"/>'
                '<resource_ref id="web"/></resource_set></rsc_colocation>')
        found = config([IP, WEB], [order, both])
        assert found.ordered("ip", "web") and not found.ordered("web", "ip") and found.together("ip", "web")
        # the members of a set that is not sequential wait for nobody
        loose = order.replace('id="s1"', 'id="s1" sequential="false"')
        assert not config([IP, WEB], [loose]).ordered("ip", "web")
        chain = ('<rsc_order id="o"><resource_set id="s1"><resource_ref id="ip"/></resource_set><resource_set id="s2">'
                 '<resource_ref id="web"/></resource_set></rsc_order>')
        assert config([IP, WEB], [chain]).ordered("ip", "web")

    def test_the_address_on_the_primary(self):
        database = pm.clone("db-clone", pm.primitive("db", "ocf:heartbeat:mariadb"), {"promotable": "true"})
        with_primary = ('<rsc_colocation id="c" rsc="ip" with-rsc="db-clone" with-rsc-role="{role}" score="INFINITY"/>')
        after = '<rsc_order id="o" first="db-clone" first-action="{action}" then="ip" then-action="start"/>'
        for role in ("Promoted", "Master"):
            found = config([IP, database], [with_primary.format(role=role), after.format(action="promote")])
            assert found.with_promoted("ip", "db") and found.ordered("db", "ip", "promote")
        found = config([IP, database], [with_primary.format(role="Started"), after.format(action="start")])
        assert not found.with_promoted("ip", "db") and not found.ordered("db", "ip", "promote")

    def test_meta_attributes_from_the_nearest_holder(self):
        web = pm.primitive("web", "systemd:nginx", meta={"migration-threshold": 2})
        found = config([pm.group("site", IP, web, meta={"migration-threshold": 5})], defaults={"migration-threshold": 9, "a": 1})
        assert [found.effective_meta(one, "migration-threshold") for one in ("web", "ip", "other")] == ["2", "5", "9"]
        assert found.effective_meta("web", "a") == "1" and found.effective_meta("web", "b", "x") == "x"

    def test_a_ban_on_the_resource_or_on_its_group(self):
        found = config([pm.group("site", IP, WEB)], [pm.ban("site", "o1"), pm.location("web", "o2", -pm.INFINITY),
                                                     pm.location("ip", "o3", 50)])
        assert found.forbidden("web", "o1") == ["cli-ban-site-on-o1"]
        assert found.forbidden("web", "o2") == ["location-web-o2--INFINITY"]
        assert found.forbidden("ip", "o2") == found.forbidden("ip", "o3") == []

    def test_a_location_written_as_a_rule(self):
        rule = ('<rsc_location id="l" rsc="web"><rule id="r" score="50"><expression id="e" attribute="#uname" '
                'operation="eq" value="w1"/></rule></rsc_location>')
        assert config([WEB], [rule]).locations == [pm.Location("l", "web", "w1", 50)]

    def test_monitored(self):
        never = pm.primitive("n", "systemd:nginx", monitor=None)
        zero = pm.primitive("z", "systemd:nginx", monitor="0")
        found = config([WEB, never, zero])
        assert [found.monitored(one) for one in ("web", "n", "z", "absent")] == [True, False, False, False]

    def test_a_resource_by_its_agent_and_its_parameters(self):
        found = config([IP, WEB])
        assert found.find("IPaddr2").id == found.find("ocf:heartbeat:IPaddr2", ip="192.0.2.10").id == "ip"
        assert found.find("IPaddr2", ip="192.0.2.11") is None and found.find("systemd:apache2") is None

    @pytest.mark.parametrize("text", [None, "", "<configuration", "{}"])
    def test_no_configuration(self, text):
        found = pm.Config(text)
        assert not found.ok and found.primitives == {} and not found.together("a", "b") and found.properties == {}


class TestTheProbe:
    def test_the_document_of_a_cluster(self):
        found = pm.Cluster((MOCK / "two_nodes_service.json").read_text())
        assert found.up and found.online == {"w1", "w2"} and found.nodes["w2"].leader
        assert found.votes == pm.Votes(True, 2, 2, 1, ("2Node", "Quorate", "WaitForAll"), 0)
        assert found.links == {0: pm.Link("10.77.0.12", {2})}
        assert found.where("site-web") == ["w1"] and found.resource("site-web").managed
        assert found.config.properties["cluster-name"] == found.cmap["totem.cluster_name"] == "shop"
        assert [found.sim("cold", step, "site-web") for step in range(7)] == [[], ["w1"], ["w1"], ["w2"], ["w2"], ["w1"], []]
        assert found.where("absent") == found.sim("absent", 1, "site-web") == found.sim("cold", 1, None) == []

    def test_a_cluster_without_resources(self):
        found = pm.Cluster((MOCK / "two_nodes_empty.json").read_text())
        assert found.up and found.resources == {} and found.sims == {}

    @pytest.mark.parametrize("output", [None, "", "sh: cluster-probe: not found", "{", "[]", '{"mon": null}', '{"sims": 3}'])
    def test_no_document(self, output):
        found = pm.Cluster(output)
        assert not found.up and found.online == set() and not found.votes.quorate and found.where("x") == []
        assert found.sim("cold", 1, "x") == [] and found.config.primitives == {}

    def test_the_view_to_trust(self):
        whole = pm.Cluster((MOCK / "two_nodes_service.json").read_text())
        assert pm.best_view([pm.Cluster(None), whole, pm.Cluster("")]) is whole
        assert not pm.best_view([]).up

    def test_the_command(self):
        assert pm.probe_cmd() == "/usr/local/sbin/cluster-probe 2>/dev/null"
        assert pm.probe_cmd({"cold": "-w1-w2,+w1"}) == "/usr/local/sbin/cluster-probe 'cold=-w1-w2,+w1' 2>/dev/null"

    def test_the_events_of_a_step(self):
        assert cluster_probe.events("-w1+w2") == [("-", "w1"), ("+", "w2")]
        assert cluster_probe.events("!shop-web@*") == [("!", "shop-web", "*")]
        assert cluster_probe.events("!web@w1-w1") == [("!", "web", "w1-w1")]
        assert cluster_probe.events("cold") == [("cold",)]
        for wrong in ("w1", "-w1 ", "!web", "*", "cold-w1", "colder"):
            with pytest.raises(ValueError):
                cluster_probe.events(wrong)

    def test_the_interval_of_a_failure(self):
        text = pm.render_cib({}, [IP, WEB, pm.primitive("n", "systemd:x", monitor=None)])
        assert [cluster_probe.monitor_interval(text, name) for name in ("ip", "web", "n", "absent")] == [10000, 15000, 10000, 10000]
        assert cluster_probe.monitor_interval("", "ip") == 10000

    def test_a_cold_start_forgets_what_ran_and_keeps_the_rest(self, monkeypatch, tmp_path):
        """The scheduler leaves a resource where its history says it runs: a cold start must have none."""
        cib = ('<cib><configuration><primitive id="web"/></configuration><status><node_state id="1" uname="w1"><lrm id="1">'
               '<lrm_resources><lrm_resource id="web"><lrm_rsc_op id="web_start_0"/></lrm_resource></lrm_resources></lrm>'
               '</node_state></status></cib>')
        seen = []

        def run(command, timeout=10, **environment):
            if command[0] == "crm_simulate":
                seen.append((command[1:-1], Path(command[2]).read_text()))
                Path(command[command.index("-O") + 1]).write_text(cib)
            return ""

        monkeypatch.setattr(cluster_probe, "run", run)
        assert cluster_probe.simulate(cib, "", ["cold", "-w1"], str(tmp_path)) == [{}, {}]
        (cold, erased), (_lost, kept) = seen
        assert cold[2:] == ["-S", "-O"]
        assert "lrm_rsc_op" not in erased and "<primitive" in erased and 'uname="w1"' in erased
        assert "lrm_rsc_op" in kept
        assert cluster_probe.without_history("no xml") == "no xml"

    def test_the_steps_of_a_scenario_follow_each_other(self, monkeypatch, tmp_path):
        """Each step starts from the CIB the one before left, and `*` is the node of the resource at that step."""
        commands = []

        def run(command, timeout=10, **environment):
            commands.append((command, environment))
            if command[0] == "crm_simulate":
                Path(command[command.index("-O") + 1]).write_text("x")
                return ""
            node = "w2" if environment["CIB_file"].endswith("1.xml") else "w1"
            return f'<r><resource id="web:0" role="Started"><node name="{node}"/></resource></r>'

        monkeypatch.setattr(cluster_probe, "run", run)
        states = cluster_probe.simulate("<cib/>", pm.render_cib({}, [WEB]), ["!web@*", "!web@*", "-w1+w2"], str(tmp_path))
        assert states == [{"web": {"Started": ["w2"]}}, {"web": {"Started": ["w1"]}}, {"web": {"Started": ["w1"]}}]
        simulated = [command for command, _environment in commands if command[0] == "crm_simulate"]
        one, two, three = (str(tmp_path / f"{number}.xml") for number in (1, 2, 3))
        assert simulated == [
            ["crm_simulate", "-x", str(tmp_path / "0.xml"), "-S", "-O", one, "-i", "web_monitor_15000@w1=7"],
            ["crm_simulate", "-x", one, "-S", "-O", two, "-i", "web_monitor_15000@w2=7"],
            ["crm_simulate", "-x", two, "-S", "-O", three, "-d", "w1", "-u", "w2"]]

    def test_the_failures_of_the_past_are_forgotten(self):
        cib = ('<cib><status><transient_attributes id="1"><instance_attributes id="s">'
               '<nvpair id="a" name="fail-count-web#monitor_10000" value="2"/><nvpair id="b" name="last-failure-web#x" value="1"/>'
               '<nvpair id="c" name="master-db" value="5"/></instance_attributes></transient_attributes></status></cib>')
        found = ElementTree.fromstring(cluster_probe.without_failures(cib))
        assert [pair.get("name") for pair in found.iter("nvpair")] == ["master-db"]
        assert cluster_probe.without_failures("") == ""

    def test_a_simulation_that_writes_nothing_ends_the_scenario(self, monkeypatch, tmp_path):
        monkeypatch.setattr(cluster_probe, "run", lambda *args, **kwargs: "")
        assert cluster_probe.simulate("<cib/>", "", ["-w1", "+w1"], str(tmp_path)) == []

    def test_without_a_cluster(self, monkeypatch, capsys):
        """On a machine without any of the programs the document is there, and empty."""
        monkeypatch.setenv("PATH", "/nonexistent")
        assert cluster_probe.main(["cold=-w1"]) == 0
        document = json.loads(capsys.readouterr().out)
        assert document["mon"] == document["config"] == "" and document["sims"] == {}

    def test_only_the_standard_library(self):
        names = {line.split()[1].split(".")[0] for line in Path(cluster_probe.__file__).read_text().splitlines()
                 if line.startswith(("import ", "from "))}
        assert names <= set(sys.stdlib_module_names)


class TestTheOtherReaders:
    def test_the_votes_with_a_device(self):
        text = ("Quorate:          Yes\n\nVotequorum information\n----------------------\nExpected votes:   3\n"
                "Highest expected: 3\nTotal votes:      3\nQuorum:           2  \nFlags:            Quorate Qdevice \n\n"
                "    Nodeid      Votes    Qdevice Name\n         1          1    A,V,NMW q1 (local)\n"
                "         2          1    A,V,NMW q2\n         0          1            Qdevice\n")
        assert pm.parse_votes(text) == pm.Votes(True, 3, 3, 2, ("Quorate", "Qdevice"), 1)

    def test_votes_that_block(self):
        votes = pm.parse_votes("Quorate:          No\nExpected votes:   3\nTotal votes:      1\n"
                               "Quorum:           2 Activity blocked\nFlags:            \n")
        assert votes == pm.Votes(False, 3, 1, 2, (), 0)

    def test_the_links(self):
        text = ("Local node ID 1, transport knet\nLINK ID 0 udp\n\taddr\t= 192.0.2.1\n\tstatus:\n"
                "\t\tnodeid:          1:\tlocalhost\n\t\tnodeid:          2:\tconnected\n\t\tnodeid:          3:\tdisconnected\n"
                "LINK ID 1 udp\n\taddr\t= 198.51.100.1\n\tstatus:\n\t\tnodeid:          1:\tlocalhost\n"
                "\t\tnodeid:          2:\tconnected\n\t\tnodeid:          3:\tconnected\n")
        assert pm.parse_links(text) == {0: pm.Link("192.0.2.1", {2}), 1: pm.Link("198.51.100.1", {2, 3})}

    def test_the_fencing_log(self):
        text = ("Dec 27 18:02:11.120 n2 pacemaker-fenced    [418] (finalize_op) \tnotice: Operation 'reboot' targeting n3 by "
                "n2 for pacemaker-controld.418@n1: OK (Done) | id=9e1c\n"
                "Dec 27 18:03:11.120 n2 pacemaker-fenced    [418] (finalize_op) \terror: Operation 'reboot' targeting n4 by "
                "n1 for stonith_admin.77@n1: Error (Timed out)\nanother line\n")
        assert pm.parse_fence_log(text) == [pm.Fencing("reboot", "n3", "n2", "pacemaker-controld.418", True),
                                            pm.Fencing("reboot", "n4", "n1", "stonith_admin.77", False)]
        assert pm.parse_fence_log(None) == []

    def test_the_log_of_the_bmc(self):
        lines = [{"event": "login", "accepted": False}, {"event": "reset", "node": "n3", "reset": "ForceOff", "accepted": True},
                 {"event": "reset", "node": "n4", "reset": "ForceOff", "accepted": False}]
        text = "\n".join(json.dumps(one) for one in lines) + "\nhalf a li"
        assert pm.parse_bmc_log(text) == [lines[1]]

    def test_the_server_of_the_arbiter(self):
        text = ('Cluster "pair":\n    Algorithm:\t\tFifty-Fifty split (KAP Tie-breaker)\n    Tie-breaker:\tNode with lowest node ID\n'
                "    Node ID 1:\n        Client address:\t\t::ffff:192.0.2.1:40000\n        Vote:\t\t\tACK (ACK)\n"
                "    Node ID 2:\n        Vote:\t\t\tNo change (ACK)\n")
        assert pm.parse_qnetd(text) == {"pair": {"algorithm": "Fifty-Fifty split (KAP Tie-breaker)",
                                                 "nodes": {1: "ACK (ACK)", 2: "No change (ACK)"}}}
        assert pm.parse_qnetd("") == {}
