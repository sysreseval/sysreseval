"""lib/redfish_bmc.py: the power controller of the cluster lab, over real sockets on the loopback."""
import base64
import http.client
import json
import os
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import redfish_bmc as bmc  # noqa: E402

KEY = "the key of the agents"
LOGIN = ("fence", "Secret-42")


class FakeSwitch:
    """A power switch that only remembers what it was asked."""

    def __init__(self):
        self.state = bmc.ON
        self.asked = []
        self.restarted = threading.Event()

    def off(self):
        self.asked.append("off")
        self.state = bmc.OFF

    def on(self):
        self.asked.append("on")
        self.state = bmc.ON

    def restart(self):
        self.asked.append("restart")
        self.restarted.set()


def _serve(handler):
    server = bmc.make_server("127.0.0.1", 0, handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def site(tmp_path):
    """One node behind its agent, and the BMC that reaches it: ``(ask, switch, log)``."""
    switch = FakeSwitch()
    agent = _serve(bmc.agent_handler(switch, KEY))
    log = tmp_path / "bmc.log"
    config = {"username": LOGIN[0], "password": LOGIN[1], "agent_key": KEY, "log": str(log),
              "agent_port": agent.server_address[1], "nodes": {"n1": "127.0.0.1", "gone": "127.0.0.1"}}
    server = _serve(bmc.server_handler(config))

    def ask(method, path, body=None, login=LOGIN):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
        headers = {}
        if login:
            headers["Authorization"] = "Basic " + base64.b64encode(":".join(login).encode()).decode()
        data = body if isinstance(body, (bytes, type(None))) else json.dumps(body).encode()
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        text = response.read()
        connection.close()
        return response.status, json.loads(text) if text else None

    yield ask, switch, log
    for one in (server, agent):
        one.shutdown()
        one.server_close()


class TestTheServer:
    RESET = bmc.system_uri("n1") + bmc.RESET_SUFFIX

    def test_the_root_needs_no_login_and_the_systems_do(self, site):
        ask, _switch, log = site
        assert ask("GET", "/redfish/v1/", login=None) == (200, {
            "@odata.id": "/redfish/v1", "Id": "RootService", "RedfishVersion": "1.15.0",
            "Systems": {"@odata.id": "/redfish/v1/Systems"}})
        for login in (None, ("fence", "wrong"), ("other", LOGIN[1])):
            assert ask("GET", "/redfish/v1/Systems", login=login)[0] == 401
        assert [json.loads(line)["event"] for line in log.read_text().splitlines()] == ["login"] * 3

    def test_the_members_and_one_node(self, site):
        ask, _switch, _log = site
        status, systems = ask("GET", "/redfish/v1/Systems")
        assert status == 200
        assert [one["@odata.id"] for one in systems["Members"]] == [bmc.system_uri("n1"), bmc.system_uri("gone")]
        status, node = ask("GET", bmc.system_uri("n1"))
        assert (status, node["PowerState"]) == (200, "On")
        # what fence_redfish reads to know where to send its order
        action = node["Actions"]["#ComputerSystem.Reset"]
        assert action["target"] == self.RESET
        assert set(action["ResetType@Redfish.AllowableValues"]) == {"On", "ForceOff", "ForceRestart"}
        assert ask("GET", bmc.system_uri("n9"))[0] == 404

    def test_the_power_of_a_node(self, site):
        ask, switch, log = site
        assert ask("POST", self.RESET, {"ResetType": "ForceOff"}) == (204, None)
        assert ask("GET", bmc.system_uri("n1"))[1]["PowerState"] == "Off"
        assert ask("POST", self.RESET, {"ResetType": "On"}) == (204, None)
        assert ask("POST", self.RESET, {"ResetType": "ForceRestart"}) == (204, None)
        assert switch.restarted.wait(5)
        assert switch.asked == ["off", "on", "restart"]
        events = [json.loads(line) for line in log.read_text().splitlines()]
        assert [(one["event"], one["node"], one["reset"], one["accepted"]) for one in events] == [
            ("reset", "n1", "ForceOff", True), ("reset", "n1", "On", True), ("reset", "n1", "ForceRestart", True)]

    def test_an_order_refused_changes_nothing(self, site):
        ask, switch, _log = site
        assert ask("POST", self.RESET, {"ResetType": "ForceOff"}, login=("fence", "wrong"))[0] == 401
        assert ask("POST", self.RESET, {"ResetType": "Nmi"})[0] == 400
        assert ask("POST", self.RESET, b"not json")[0] == 400
        assert ask("POST", self.RESET, b"[1]")[0] == 400
        assert ask("POST", bmc.system_uri("n9") + bmc.RESET_SUFFIX, {"ResetType": "ForceOff"})[0] == 404
        assert ask("POST", bmc.system_uri("n1"), {"ResetType": "ForceOff"})[0] == 404
        assert switch.asked == []

    def test_a_node_without_its_agent(self, tmp_path):
        """The BMC says that it has no contact, and its log tells the order as not accepted."""
        free = bmc.make_server("127.0.0.1", 0, bmc._Handler)
        port = free.server_address[1]
        free.server_close()
        log = tmp_path / "bmc.log"
        server = _serve(bmc.server_handler({"username": "u", "password": "p", "agent_key": KEY, "log": str(log),
                                            "agent_port": port, "nodes": {"n1": "127.0.0.1"}}))
        try:
            login = {"Authorization": "Basic " + base64.b64encode(b"u:p").decode()}
            connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
            connection.request("GET", bmc.system_uri("n1"), headers=login)
            response = connection.getresponse()
            assert (response.status, b"No contact" in response.read()) == (503, True)
            connection.request("POST", self.RESET, body=b'{"ResetType": "ForceOff"}', headers=login)
            response = connection.getresponse()
            assert (response.status, b"No contact" in response.read()) == (503, True)
            assert json.loads(log.read_text())["accepted"] is False
            connection.close()
        finally:
            server.shutdown()
            server.server_close()


class TestTheAgent:
    def test_the_key_is_asked(self):
        switch = FakeSwitch()
        server = _serve(bmc.agent_handler(switch, KEY))
        port = server.server_address[1]
        try:
            assert bmc.ask_agent("127.0.0.1", port, KEY) == "On"
            assert bmc.ask_agent("127.0.0.1", port, KEY, "ForceOff") == "Off"
            for key, reset in (("another", "On"), (KEY, "Nmi")):
                with pytest.raises(OSError):
                    bmc.ask_agent("127.0.0.1", port, key, reset)
            assert switch.asked == ["off"]
        finally:
            server.shutdown()
            server.server_close()


class RecordedSwitch(bmc.PowerSwitch):
    killed = 0

    def _kill_everything(self):
        type(self).killed += 1


@pytest.fixture
def machine(monkeypatch, tmp_path):
    """A switch on a machine of three links, and the commands it runs."""
    links = [{"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8, "scope": "host"}]},
             {"ifname": "eth0", "addr_info": [{"local": "192.0.2.1", "prefixlen": 24, "scope": "global"},
                                              {"local": "fe80::1", "prefixlen": 64, "scope": "link"}]},
             {"ifname": "eth1", "addr_info": [{"local": "198.51.100.1", "prefixlen": 24, "scope": "global"}]}]
    routes = [{"dst": "default", "gateway": "192.0.2.254"}, {"dst": "192.0.2.0/24", "protocol": "kernel"}]
    commands = []

    def run(*command, check=False):
        if command[:3] == ("ip", "-j", "address"):
            return json.dumps(links)
        if command[:3] == ("ip", "-j", "route"):
            return json.dumps(routes)
        commands.append(" ".join(command))
        return ""

    monkeypatch.setattr(bmc, "_run", run)
    RecordedSwitch.killed = 0
    switch = RecordedSwitch(("eth1",), str(tmp_path / "state"), boot_time=0.0)
    switch.remember()
    return switch, links, commands


class TestThePowerSwitch:
    def test_off_then_on(self, machine):
        switch, links, commands = machine
        # a service address the cluster put after the start
        links[1]["addr_info"].append({"local": "192.0.2.100", "prefixlen": 24, "scope": "global"})
        switch.off()
        assert (switch.state, RecordedSwitch.killed) == ("Off", 1)
        # the link first: no process can say goodbye; the kept link and lo are left alone
        assert commands[0] == "ip link set dev eth0 down"
        assert not any("eth1" in one or " lo" in one for one in commands)
        assert "ip address del 192.0.2.100/24 dev eth0" in commands
        assert not any("del 192.0.2.1/24" in one for one in commands)
        assert any(one.startswith("systemctl mask --runtime") and "pacemaker.service" in one for one in commands)
        commands.clear()
        switch.off()
        assert (commands, RecordedSwitch.killed) == ([], 1)
        switch.on().join(10)
        assert switch.state == "On"
        assert commands[:3] == ["ip address replace 192.0.2.1/24 dev eth0", "ip link set dev eth0 up",
                                "ip route replace default via 192.0.2.254"]
        assert commands[-1] == "systemctl start --no-block multi-user.target"
        assert not any("192.0.2.100" in one for one in commands)
        commands.clear()
        assert switch.on() is None
        assert commands == []

    def test_the_power_is_back_before_the_node_has_booted(self, machine):
        switch, _links, commands = machine
        switch.boot_time = 0.4
        switch.off()
        commands.clear()
        boot = switch.on()
        assert (switch.state, commands) == ("On", [])
        boot.join(10)
        assert commands[-1] == "systemctl start --no-block multi-user.target"

    def test_a_cut_during_the_boot(self, machine):
        switch, _links, commands = machine
        switch.off()
        switch.boot_time = 0.4
        overtaken = switch.on()
        switch.off()
        assert (switch.state, RecordedSwitch.killed) == ("Off", 2)
        commands.clear()
        overtaken.join(10)
        assert (switch.state, commands) == ("Off", [])

    def test_a_boot_lasts_longer_than_the_loss_takes_to_be_seen(self):
        # two rounds of the token timeout of four nodes (3000 + 2 * 650 ms), and the consensus of 1.2 of it
        assert bmc.PowerSwitch().boot_time == bmc.BOOT_TIME >= 2.2 * 4.3

    def test_the_addresses_of_the_start_are_kept(self, machine):
        switch, links, _commands = machine
        links[1]["addr_info"] = []
        switch.remember()
        assert switch.remembered()["links"] == [{"name": "eth0", "addresses": ["192.0.2.1/24"]}]


class TestWhoDies:
    TABLE = {1: (0, "/init.scope"), 10: (1, "/system.slice/pacemaker.service"), 11: (10, "/system.slice/pacemaker.service"),
             20: (1, "/system.slice/power-agent.service"), 21: (1, "/system.slice/systemd-journald.service"),
             30: (1, "/user.slice/user-104.slice/session-1.scope"), 31: (30, "/user.slice/user-104.slice/session-1.scope"),
             40: (0, "/"), 41: (40, "/")}

    def test_the_daemon_of_a_login_session_too_and_never_a_terminal(self):
        assert bmc.doomed(self.TABLE, own=20) == [10, 11, 30, 31]

    def test_a_parent_that_is_gone_and_a_loop(self):
        assert bmc.doomed({1: (0, "/"), 5: (99, "/"), 6: (7, "/"), 7: (6, "/")}, own=2) == []

    def test_the_table_of_a_proc(self, tmp_path):
        for pid, stat, group in ((7, "7 (a) b) S 1 7 7", "0::/system.slice/x.service\n"), (8, "8 (sh", "0::/\n")):
            (tmp_path / str(pid)).mkdir()
            (tmp_path / str(pid) / "stat").write_text(stat)
            (tmp_path / str(pid) / "cgroup").write_text(group)
        (tmp_path / "self").mkdir()
        assert bmc.processes(str(tmp_path)) == {7: (1, "/system.slice/x.service")}


class TestTheCommands:
    @pytest.mark.parametrize("name, reset, answer", [("power-cut", "ForceOff", "Off"), ("power-back", "On", "On")])
    def test_the_two_names(self, monkeypatch, tmp_path, capsys, name, reset, answer):
        config = tmp_path / "agent.json"
        config.write_text(json.dumps({"listen": "192.0.2.9", "agent_key": KEY}))
        asked = []
        monkeypatch.setattr(sys, "argv", [f"/usr/local/sbin/{name}", "--config", str(config)])
        monkeypatch.setattr(bmc, "ask_agent", lambda *args: asked.append(args) or answer)
        assert bmc.main() == 0
        assert asked == [("192.0.2.9", bmc.AGENT_PORT, KEY, reset)]
        assert capsys.readouterr().out == f"power: {answer.lower()}\n"

    def test_only_the_standard_library(self):
        text = Path(bmc.__file__).read_text()
        names = {line.split()[1].split(".")[0] for line in text.splitlines() if line.startswith(("import ", "from "))}
        assert names <= set(sys.stdlib_module_names)
        assert os.path.basename(bmc.AGENT_CONFIG) == "power-agent.json"
