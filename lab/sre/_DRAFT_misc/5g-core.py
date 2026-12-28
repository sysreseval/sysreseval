"""5G core network: Open5GS and UERANSIM (written in English first, its French in _TRANSLATIONS['fr']).

A 5G standalone network cut into seven independent pieces. A 5G network is one chain (subscribers, N2,
registration, sessions, user plane), so each piece gets its own seat: one or two visible machines that start from
the files the packages install, and the rest of its chain on hidden machines that are already right. Three hidden
cores, so that a mistake in one part cannot reach another.

Machines (17, image mobile13, systemd, privileged for the TUN devices):

    visible  db1          part 1  the subscriber database of core1 (MongoDB, open5gs-dbctl, mongosh)
             amf2, gnb2   part 2  an AMF alone and its first cell
             ue3          part 3  a phone
             upf4         part 4  a UPF with its N4, N3 and N6 sides
             smf5, upf5   part 5  the SMF and the UPF of a second slice
             gnb6, ue6    part 6  a cell and a phone started with three faults
             ue7          bonus   a phone that conceals its identity
    hidden   core1, ran1  part 1  a whole core whose UDR and PCF read db1; a cell and five test phones
             cell2        part 2  the colleague's cell, in the second tracking area
             core, ran    parts 3, 4, 6 and the bonus: a whole core with a second SMF for the DNN of part 4 and
                          the data networks; two cells, the test phone and the talking phone of part 4
             core5, ran5  part 5  a core serving the first slice; two cells, one test phone per slice

Parts (94 points, 6 of bonus), graded by what works when the evaluation runs:

    part1 (14)  three SIM cards created (a static address and an AMBR, a slice and an OP), a stolen one removed:
                the test phones of ran1 are attached and read
    part2 (14)  the AMF on its N2 address with its PLMN, two tracking areas and its name; the gNB of gnb2
                accepted, the colleague's cell too; typed: the gNB id of that cell
    part3 (18)  the phone registered, two PDU sessions, a route per data network; typed: two code words
    part4 (16)  the UPF (PFCP, GTP-U, ogstun), forwarding and source NAT: a test phone reaches the data network;
                typed, from captures: the address of a phone, the N3 address of its gNB, the word it sends
    part5 (16)  the SMF registered for its slice and DNN only, its UPF, the phone of the new slice served and
                the phone of the first slice left to the operator's SMF
    part6 (16)  three faults, one per family (NG Setup, registration, session or tunnel), graded by symptom
    bonus  (6)  the SUCI the operator's AMF received was made with profile A and the right key

States: initial; solve_part1 ... solve_part6 and solve_bonus_suci (one piece each, its form filled through the
cheat answers); final (everything).

The hidden ran machines run lib/fiveg_probe.py: test phones attached afresh at each evaluation and, for the
student, on request through a small page (parts 1, 4 and 5); a phone that keeps sending a code word (part 4);
gNBs that ask for their AMF until it accepts them.

Drawn per instance: every network and address, the PLMN of each operator, tracking areas, cell identities, IMSIs,
keys, DNN names, pools, slice differentiators, the AMF name, the home network key pair, the code words, and the
three faults of part 6. The course uses 999/70, the documentation addresses and other names.
"""
import random
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network

from SRE.common import TranslatedText
from SRE.lib_sre import (Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, instructor, hint, info_subtitle,
                         info_toc)
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s, random_ips_from_topology
from net_config import set_net_config_entry
from state_helpers import WAIT_FOR_SYSTEMD_CMD
import fiveg

default_language = "en"
tr = make_tr(default_language)

title = tr("5G core network: Open5GS and UERANSIM", fr="Cœur de réseau 5G : Open5GS et UERANSIM")
lab_version = "1.0"

allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 180
eval_before_exit = True
export_kathara_project = False          # the export would show the hidden cores

IMAGE = sre_docker_image("mobile13")
INIT = {"image": IMAGE, "privileged": True, "entrypoint": "/sbin/init"}
HIDDEN = {**INIT, "hidden": True, "allow_connection": False}

# one network per link of a part: <interface>_<part>; bh* = the backhaul of a hidden core, never shown
TOPOLOGY = {
    "db_1": {"db1": 0, "core1": 0},
    "test_1": {"db1": 1, "ran1": 1},
    "bh_1": {"core1": 1, "ran1": 0},
    "n2_2": {"amf2": 0, "gnb2": 0, "cell2": 0},
    "radio": {"ue3": 0, "ue7": 0, "ran": 0},
    "bh": {"core": 0, "ran": 1},
    "n4_4": {"upf4": 0, "core": 1},
    "n3_4": {"upf4": 1, "ran": 2},
    "n6_4": {"upf4": 2, "core": 2},
    "sbi_5": {"smf5": 0, "core5": 0},
    "n4_5": {"smf5": 1, "upf5": 0},
    "n3_5": {"upf5": 1, "ran5": 1},
    "bh_5": {"core5": 1, "ran5": 0},
    "n2_6": {"gnb6": 0, "core": 3},
    "radio_6": {"gnb6": 1, "ue6": 0},
}
POOLS = ("pool_1a", "pool_1b", "pool_3a", "pool_3b", "pool_4", "pool_5a", "pool_5b", "pool_6", "pool_7")
DATA_NETWORKS = ("dn_3a", "dn_3b")
# never drawn: the pool the packages ship and the second pool of the course (10.45 and 10.46), and the
# networks the engines use on a host
EXCLUDED = [IPv4Network("10.0.0.0/16"), IPv4Network("10.45.0.0/16"), IPv4Network("10.46.0.0/16"),
            IPv4Network("172.17.0.0/16")]

DNN_NAMES = ("office", "campus", "meters", "fleet", "cameras", "sensors", "video", "voice", "telemetry", "kiosk",
             "factory", "harbour", "clinic", "depot", "library", "stadium")
CITIES = ("lyon", "turin", "porto", "gdansk", "malmo", "bergen", "split", "cork", "graz", "ghent")
WORD_HEADS = ("amber", "cobalt", "coral", "ivory", "jade", "olive", "saffron", "scarlet", "silver", "violet")
WORD_TAILS = ("falcon", "heron", "lynx", "marten", "otter", "raven", "salmon", "swift", "tern", "wren")
RESOLVERS = ("9.9.9.9", "1.1.1.1", "8.8.8.8", "149.112.112.112", "1.0.0.1", "8.8.4.4")
AMBR_DOWN = (20, 40, 50, 80, 100)        # Mbit/s
AMBR_UP = (5, 10, 15, 25)
FAULTS = (("mnc", "tac", "amf"), ("key", "optype", "plmn"), ("dnn", "sd", "gtp"))

PHONES_JSON = f"{fiveg.PROBE_DIR}/phones.json"
BEACON_JSON = f"{fiveg.PROBE_DIR}/beacon.json"
START_SH = f"{fiveg.PROBE_DIR}/start.sh"
DN_NFT = f"{fiveg.PROBE_DIR}/dn.nft"
SMF4 = "smf4"
SMF4_ADDRESS = "127.0.0.41"
CELL_LOCAL = "127.0.0.1"                # the radio link of a hidden gNB for the phones of its own machine
CELL_LOCAL_B = "127.0.0.2"
NAT_TABLE = "upf_nat"


def _sim(plmn, used: set, op: bool = False) -> dict:
    imsi = fiveg.random_imsi(plmn[0], plmn[1], used)
    used.add(imsi)
    sim = {"imsi": imsi, "k": fiveg.random_hex(32)}
    sim["op" if op else "opc"] = fiveg.random_hex(32)
    return sim


def _swap(text: str) -> str:
    """*text* with two neighbouring characters exchanged (a typing mistake)."""
    for i in range(len(text) // 2, len(text) - 1):
        if text[i] != text[i + 1]:
            return text[:i] + text[i + 1] + text[i] + text[i + 2:]
    return text[::-1]


@dataclass(slots=True)
class Data(Data0):
    p1: dict = field(default_factory=dict)      # part 1: the operator of core1 and its SIM cards
    p2: dict = field(default_factory=dict)      # part 2: the AMF of amf2 and its two cells
    ref: dict = field(default_factory=dict)     # the operator of core (parts 3, 4, 6 and the bonus)
    p3: dict = field(default_factory=dict)
    p4: dict = field(default_factory=dict)
    p5: dict = field(default_factory=dict)      # part 5: the operator of core5 and its two slices
    p6: dict = field(default_factory=dict)
    p7: dict = field(default_factory=dict)      # the bonus

    @classmethod
    def generate(cls):
        data = cls()
        names = list(TOPOLOGY) + list(POOLS) + list(DATA_NETWORKS)
        for name, network in zip(names, random_ipv4networks(masks=[24] * len(names), from_private_network=True,
                                                            exclude=EXCLUDED)):
            setattr(data.nets, name, network)
        random_ips_from_topology(data, TOPOLOGY)
        plmns = []
        for _ in range(4):
            plmns.append(fiveg.random_plmn(plmns))
        plmn1, plmn2, plmn, plmn5 = plmns
        dnns = random.sample(DNN_NAMES, 10)
        tacs = random.sample(range(100, 10000), 8)
        sds = []
        for _ in range(6):
            sds.append(fiveg.random_sd(sds))
        gnb_ids = []
        ncis = []
        for _ in range(9):
            ncis.append(fiveg.random_nci(gnb_ids))
            gnb_ids.append(fiveg.gnb_id(ncis[-1]))
        words = [f"{h}-{t}-{random.randint(10, 99)}"
                 for h, t in zip(random.sample(WORD_HEADS, 3), random.sample(WORD_TAILS, 3))]
        used: set = set()

        data.p1 = {"mcc": plmn1[0], "mnc": plmn1[1], "tac": tacs[0], "nci": ncis[0], "sd": sds[0],
                   "dnn_a": dnns[0], "dnn_b": dnns[1],
                   "plain": _sim(plmn1, used), "static": _sim(plmn1, used), "slice": _sim(plmn1, used, op=True),
                   "stolen": _sim(plmn1, used), "other": _sim(plmn1, used),
                   "down": random.choice(AMBR_DOWN), "up": random.choice(AMBR_UP)}
        data.ips.static_1 = cls._host(data.nets.pool_1a, 100, 199)
        data.p2 = {"mcc": plmn2[0], "mnc": plmn2[1], "tac": tacs[1], "tac_b": tacs[2],
                   "amf_name": f"amf-{random.choice(CITIES)}", "nci": ncis[1], "nci_b": ncis[2]}
        data.ref = {"mcc": plmn[0], "mnc": plmn[1], "tac": tacs[3], "nci": ncis[3], "nci_4": ncis[4]}
        data.p3 = {"sim": _sim(plmn, used), "dnn_a": dnns[2], "dnn_b": dnns[3], "word_a": words[0],
                   "word_b": words[1]}
        data.ips.dn_3a = cls._host(data.nets.dn_3a, 10, 99)
        data.ips.dn_3b = cls._host(data.nets.dn_3b, 10, 99)
        data.p4 = {"dnn": dnns[4], "phone": _sim(plmn, used), "beacon": _sim(plmn, used), "word": words[2]}
        data.ips.beacon_4 = cls._host(data.nets.pool_4, 100, 199)
        # the page of the test phone of part 4 has an address of its own: the N3 address of the cell is an answer
        data.ips.bench_4 = random_ipv4s(data.nets.n3_4, 1, exclude_ips=[data.ips.upf4_n3_4, data.ips.ran_n3_4])[0]
        data.p5 = {"mcc": plmn5[0], "mnc": plmn5[1], "tac": tacs[4], "nci_a": ncis[5], "nci_b": ncis[6],
                   "sd_a": sds[1], "sd_b": sds[2], "dnn_a": dnns[5], "dnn_b": dnns[6],
                   "phone_a": _sim(plmn5, used), "phone_b": _sim(plmn5, used), "dns": random.choice(RESOLVERS)}
        sim6 = _sim(plmn, used, op=True)
        wrong_mnc = random.choice([m for m in (f"{n:02d}" for n in range(1, 99)) if m != plmn[1]])
        data.p6 = {"tac": tacs[5], "nci": ncis[7], "sd": sds[3], "dnn": dnns[7], "sim": sim6,
                   "faults": [random.choice(family) for family in FAULTS],
                   "wrong_mnc": wrong_mnc, "wrong_tac": tacs[6], "wrong_key": _swap(sim6["k"]),
                   "wrong_dnn": dnns[9], "wrong_sd": sds[4]}
        data.ips.wrong_amf_6 = random_ipv4s(data.nets.n2_6, 1,
                                            exclude_ips=[data.ips.gnb6_n2_6, data.ips.core_n2_6])[0]
        private = fiveg.random_hex(64, upper=False)
        data.p7 = {"sim": _sim(plmn, used), "dnn": dnns[8], "key_id": random.randint(2, 9), "private": private,
                   "public": fiveg.home_network_key(private)[1]}
        return data

    @staticmethod
    def _host(network: IPv4Network, low: int, high: int) -> IPv4Interface:
        return IPv4Interface(f"{network.network_address + random.randint(low, high)}/{network.prefixlen}")

    def ip(self, name: str) -> str:
        return str(getattr(self.ips, name).ip)

    def net(self, name: str) -> str:
        return str(getattr(self.nets, name))

    def gw(self, pool: str) -> str:
        """The gateway of a pool: its first address, on the ``ogstun`` of its UPF."""
        return str(getattr(self.nets, pool).network_address + 1)

    def pool(self, pool: str, dnn: str) -> tuple:
        return (self.net(pool), self.gw(pool), dnn)

    def dynamic(self, pool: str) -> str:
        """What the SMF of a pool hands out by itself: the static addresses of the lab (hosts 100 to 199) are
        out of it, so a phone without a static address never gets the address of one that has."""
        first = getattr(self.nets, pool).network_address
        return f"{first + 2}-{first + 99}"


# ---------------------------------------------------------------------------
# the files of the machines (hidden machines, solve states, solutions)
# ---------------------------------------------------------------------------


def _gnb_unit(name: str, node: str) -> dict:
    """The unit of a gNB of a hidden machine: started again until its AMF answers."""
    return {f"/etc/systemd/system/sre-gnb-{name}.service":
            fiveg.probe_unit(f"gNB {name}", f"gnb {fiveg.UERANSIM_DIR}/{name}.yaml {node}")}


def _bench_unit(address: str) -> str:
    """The page of the test phones of a hidden machine, for who works on the part (one address, one network)."""
    return fiveg.probe_unit("The test phones", f"bench {PHONES_JSON} {address} {fiveg.BENCH_PORT}")


def bench_url(d: "Data", name: str) -> str:
    return f"http://{d.ip(name)}:{fiveg.BENCH_PORT}"


def _restart_upf_cmd() -> str:
    """The UPF started again; ends once its SMF, which asks every few seconds, has the association."""
    return fiveg.wait_log_cmd(fiveg.log_path("upf"), "PFCP associated", f"systemctl restart {fiveg.unit('upf')}")


def _start_script(units, before=(), database: bool = False) -> str:
    lines = ["#!/bin/sh", *before, "systemctl daemon-reload"]
    if database:
        lines += ["systemctl enable -q --now mongod", fiveg.load_subscribers_cmd()]
    lines += ["systemctl start systemd-networkd 2>/dev/null; sleep 1",
              "systemctl enable -q --now " + " ".join(units)]
    return "\n".join(lines) + "\n"


def core1_files(d: Data) -> dict:
    p = d.p1
    pools = [d.pool("pool_1a", p["dnn_a"]), d.pool("pool_1b", p["dnn_b"])]
    smfs = [dict(sessions=[(*pools[0], d.dynamic("pool_1a")), pools[1]], upfs=[(fiveg.LOOPBACK["upf"], [])])]
    files = fiveg.core_files(p["mcc"], p["mnc"], [p["tac"]], [d.ip("core1_bh_1")], [(1, None), (1, p["sd"])],
                             smfs=smfs, upf=dict(sessions=pools, gtpu_address=d.ip("core1_bh_1")),
                             database=d.ip("db1_db_1"))
    files[START_SH] = _start_script(fiveg.core_units(smfs, upf=True, database=False),
                                    before=["sysctl -qw net.ipv4.ip_forward=0"])
    return files


def ran1_phones(d: Data) -> list:
    p = d.p1
    plmn = (p["mcc"], p["mnc"])

    def one(name, sim, sessions, op_type="OPC"):
        return fiveg.phone(name, sim["imsi"], *plmn, sim["k"], sim.get("opc") or sim["op"], CELL_LOCAL, sessions,
                           op_type=op_type)

    plain = [(p["dnn_a"], 1, None)]
    return [one("sim1", p["plain"], plain), one("sim2", p["static"], plain),
            one("sim3", p["slice"], [(p["dnn_b"], 1, p["sd"])], op_type="OP"),
            one("stolen", p["stolen"], plain), one("other", p["other"], plain)]


def ran1_files(d: Data) -> dict:
    p = d.p1
    node = fiveg.gnb_name(p["mcc"], p["mnc"], p["nci"])
    files = {f"{fiveg.UERANSIM_DIR}/cell.yaml": fiveg.gnb_config(
        p["mcc"], p["mnc"], p["nci"], p["tac"], CELL_LOCAL, d.ip("ran1_bh_1"), d.ip("ran1_bh_1"),
        [d.ip("core1_bh_1")], [(1, None), (1, p["sd"])]),
        PHONES_JSON: fiveg.probe_spec(ran1_phones(d)),
        "/etc/systemd/system/sre-bench.service": _bench_unit(d.ip("ran1_test_1")),
        **_gnb_unit("cell", node)}
    files[START_SH] = _start_script(["sre-gnb-cell", "sre-bench"])
    return files


def db1_subscribers(d: Data) -> list:
    p = d.p1
    return [fiveg.subscriber(p[name]["imsi"], p[name]["k"], opc=p[name]["opc"], sessions=[{"dnn": p["dnn_a"]}])
            for name in ("stolen", "other")]


def part1_commands(d: Data) -> list:
    """What part 1 asks, as typed on db1."""
    p = d.p1
    sim1, sim2, sim3 = p["plain"], p["static"], p["slice"]
    update = ('db.subscribers.updateOne({imsi: "%s"}, {$set: {"security.op": "%s", "security.opc": null}})'
              % (sim3["imsi"], sim3["op"]))
    return [
        fiveg.dbctl("add_ue_with_apn", sim1["imsi"], sim1["k"], sim1["opc"], p["dnn_a"]),
        fiveg.dbctl("add_ue_with_apn", sim2["imsi"], sim2["k"], sim2["opc"], p["dnn_a"]),
        fiveg.dbctl("static_ip", sim2["imsi"], d.ip("static_1")),
        fiveg.dbctl("ambr_speed", sim2["imsi"], p["down"], 2, p["up"], 2),
        fiveg.dbctl("add_ue_with_slice", sim3["imsi"], sim3["k"], sim3["op"], p["dnn_b"], 1, p["sd"]),
        f"mongosh --quiet open5gs --eval '{update}'",
        fiveg.dbctl("remove", p["stolen"]["imsi"]),
    ]


def amf2_yaml(d: Data) -> str:
    p = d.p2
    return fiveg.to_yaml(fiveg.amf_config(p["mcc"], p["mnc"], [p["tac"], p["tac_b"]], [d.ip("amf2")],
                                          amf_name=p["amf_name"], max_ue=1024))


def gnb2_yaml(d: Data) -> str:
    p = d.p2
    return fiveg.gnb_config(p["mcc"], p["mnc"], p["nci"], p["tac"], d.ip("gnb2"), d.ip("gnb2"), d.ip("gnb2"),
                            [d.ip("amf2")])


def cell2_files(d: Data) -> dict:
    p = d.p2
    node = fiveg.gnb_name(p["mcc"], p["mnc"], p["nci_b"])
    files = {f"{fiveg.UERANSIM_DIR}/cell.yaml": fiveg.gnb_config(
        p["mcc"], p["mnc"], p["nci_b"], p["tac_b"], CELL_LOCAL, d.ip("cell2"), d.ip("cell2"), [d.ip("amf2")]),
        **_gnb_unit("cell", node)}
    files[START_SH] = _start_script(["sre-gnb-cell"])
    return files


def ref_pools(d: Data) -> list:
    return [d.pool("pool_3a", d.p3["dnn_a"]), d.pool("pool_3b", d.p3["dnn_b"]), d.pool("pool_7", d.p7["dnn"]),
            d.pool("pool_6", d.p6["dnn"])]


def core_subscribers(d: Data) -> list:
    p3, p4, p6, p7 = d.p3, d.p4, d.p6, d.p7
    return [
        fiveg.subscriber(p3["sim"]["imsi"], p3["sim"]["k"], opc=p3["sim"]["opc"],
                         sessions=[{"dnn": p3["dnn_a"]}, {"dnn": p3["dnn_b"]}]),
        fiveg.subscriber(p4["phone"]["imsi"], p4["phone"]["k"], opc=p4["phone"]["opc"],
                         sessions=[{"dnn": p4["dnn"]}]),
        fiveg.subscriber(p4["beacon"]["imsi"], p4["beacon"]["k"], opc=p4["beacon"]["opc"],
                         sessions=[{"dnn": p4["dnn"], "ipv4": d.ip("beacon_4")}]),
        fiveg.subscriber(p6["sim"]["imsi"], p6["sim"]["k"], op=p6["sim"]["op"],
                         sessions=[{"dnn": p6["dnn"], "sst": 1, "sd": p6["sd"]}]),
        fiveg.subscriber(p7["sim"]["imsi"], p7["sim"]["k"], opc=p7["sim"]["opc"], sessions=[{"dnn": p7["dnn"]}]),
    ]


def hnet_path(d: Data) -> str:
    return f"{fiveg.HNET_DIR}/sre-{d.p7['key_id']}.key"


def core_files(d: Data) -> dict:
    ref, p3, p4, p6, p7 = d.ref, d.p3, d.p4, d.p6, d.p7
    pools = ref_pools(d)
    smfs = [
        dict(sessions=pools, upfs=[(fiveg.LOOPBACK["upf"], [])],
             info=[(1, None, [p3["dnn_a"], p3["dnn_b"], p7["dnn"]]), (1, p6["sd"], [p6["dnn"]])]),
        dict(name=SMF4, address=SMF4_ADDRESS, pfcp_address=d.ip("core_n4_4"),
             sessions=[(*d.pool("pool_4", p4["dnn"]), d.dynamic("pool_4"))],
             upfs=[(d.ip("upf4_n4_4"), [p4["dnn"]])],
             info=[(1, None, [p4["dnn"]])]),
    ]
    files = fiveg.core_files(ref["mcc"], ref["mnc"], [ref["tac"], p6["tac"]],
                             [d.ip("core_bh"), d.ip("core_n2_6")], [(1, None), (1, p6["sd"])], smfs=smfs,
                             upf=dict(sessions=pools, gtpu_address=d.ip("core_bh")),
                             hnet=[(p7["key_id"], 1, hnet_path(d))])
    files[hnet_path(d)] = fiveg.home_network_key(p7["private"])[0]
    files[fiveg.SUBSCRIBERS_JS] = fiveg.subscribers_js(core_subscribers(d))
    dn = {"3a": (d.ip("dn_3a"), p3["word_a"]), "3b": (d.ip("dn_3b"), p3["word_b"]), "4": (d.ip("core_n6_4"), "ok")}
    for name, (address, word) in dn.items():
        files[f"/etc/systemd/system/sre-dn-{name}.service"] = fiveg.probe_unit(
            f"Data network {name}", f"dn {address} {fiveg.DN_PORT} {word}")
    files[DN_NFT] = (
        "table inet sre5g {\n  chain input {\n    type filter hook input priority 0; policy accept;\n"
        f"    ip daddr {d.ip('dn_3a')} ip saddr != {d.net('pool_3a')} drop\n"
        f"    ip daddr {d.ip('dn_3b')} ip saddr != {d.net('pool_3b')} drop\n  }}\n}}\n")
    before = ["sysctl -qw net.ipv4.ip_forward=0", f"ip addr add {d.ip('dn_3a')}/32 dev lo",
              f"ip addr add {d.ip('dn_3b')}/32 dev lo", f"nft -f {DN_NFT}"]
    files[START_SH] = _start_script(fiveg.core_units(smfs, upf=True, database=True)
                                    + [f"sre-dn-{name}" for name in dn], before=before, database=True)
    return files


def part4_url(d: Data) -> str:
    return f"http://{d.ip('core_n6_4')}/"


def ran_files(d: Data) -> dict:
    ref, p4 = d.ref, d.p4
    plmn = (ref["mcc"], ref["mnc"])
    cell, cell4 = fiveg.gnb_name(*plmn, ref["nci"]), fiveg.gnb_name(*plmn, ref["nci_4"])
    sessions = [(p4["dnn"], 1, None)]
    probe = fiveg.phone("phone4", p4["phone"]["imsi"], *plmn, p4["phone"]["k"], p4["phone"]["opc"], CELL_LOCAL_B,
                        sessions, checks=[fiveg.http_check(p4["dnn"], part4_url(d))])
    beacon = fiveg.phone("beacon", p4["beacon"]["imsi"], *plmn, p4["beacon"]["k"], p4["beacon"]["opc"],
                         CELL_LOCAL_B, sessions)
    beacon_spec = fiveg.probe_spec([beacon])[:-2] + (
        ',\n "url": "%sreport?word=%s",\n "period": 4,\n "lifetime": 45\n}\n' % (part4_url(d), p4["word"]))
    files = {
        f"{fiveg.UERANSIM_DIR}/cell.yaml": fiveg.gnb_config(*plmn, ref["nci"], ref["tac"], d.ip("ran_radio"),
                                                           d.ip("ran_bh"), d.ip("ran_bh"), [d.ip("core_bh")]),
        f"{fiveg.UERANSIM_DIR}/cell4.yaml": fiveg.gnb_config(*plmn, ref["nci_4"], ref["tac"], CELL_LOCAL_B,
                                                            d.ip("ran_bh"), d.ip("ran_n3_4"), [d.ip("core_bh")]),
        PHONES_JSON: fiveg.probe_spec([probe]),
        BEACON_JSON: beacon_spec,
        "/etc/systemd/system/sre-beacon.service": fiveg.probe_unit("The phone that reports", f"beacon {BEACON_JSON}"),
        "/etc/systemd/system/sre-bench.service": _bench_unit(d.ip("bench_4")),
        **_gnb_unit("cell", cell), **_gnb_unit("cell4", cell4)}
    files[START_SH] = _start_script(["sre-gnb-cell", "sre-gnb-cell4", "sre-beacon", "sre-bench"],
                                    before=[f"ip addr add {d.ips.bench_4} dev eth{TOPOLOGY['n3_4']['ran']}"])
    return files


def ue3_yaml(d: Data) -> str:
    ref, p = d.ref, d.p3
    return fiveg.ue_config(p["sim"]["imsi"], ref["mcc"], ref["mnc"], p["sim"]["k"], p["sim"]["opc"],
                           [d.ip("ran_radio")], [(p["dnn_a"], 1, None), (p["dnn_b"], 1, None)])


def upf4_yaml(d: Data) -> str:
    return fiveg.to_yaml(fiveg.upf_config([d.pool("pool_4", d.p4["dnn"])], d.ip("upf4_n3_4"),
                                          pfcp_address=d.ip("upf4_n4_4"), max_ue=1024))


def tun_network(d: Data, pool: str) -> str:
    return fiveg.tun_network([fiveg.gateway_interface(d.net(pool), d.gw(pool))])


def nat_commands(d: Data) -> list:
    """The source NAT of upf4 towards its data network (N6 = eth2)."""
    return [f"nft add table ip {NAT_TABLE}",
            f"nft 'add chain ip {NAT_TABLE} postrouting {{ type nat hook postrouting priority 100 ; }}'",
            f"nft add rule ip {NAT_TABLE} postrouting ip saddr {d.net('pool_4')} oifname eth2 masquerade"]


def core5_subscribers(d: Data) -> list:
    p = d.p5
    return [fiveg.subscriber(p["phone_a"]["imsi"], p["phone_a"]["k"], opc=p["phone_a"]["opc"],
                             sessions=[{"dnn": p["dnn_a"], "sst": 1, "sd": p["sd_a"]}]),
            fiveg.subscriber(p["phone_b"]["imsi"], p["phone_b"]["k"], opc=p["phone_b"]["opc"],
                             sessions=[{"dnn": p["dnn_b"], "sst": 1, "sd": p["sd_b"]}])]


def core5_files(d: Data) -> dict:
    p = d.p5
    pools = [d.pool("pool_5a", p["dnn_a"])]
    smfs = [dict(sessions=pools, upfs=[(fiveg.LOOPBACK["upf"], [])], info=[(1, p["sd_a"], [p["dnn_a"]])])]
    files = fiveg.core_files(p["mcc"], p["mnc"], [p["tac"]], [d.ip("core5_bh_5")],
                             [(1, p["sd_a"]), (1, p["sd_b"])], smfs=smfs,
                             upf=dict(sessions=pools, gtpu_address=d.ip("core5_bh_5")),
                             scp_addresses=[d.ip("core5_sbi_5")])
    files[fiveg.SUBSCRIBERS_JS] = fiveg.subscribers_js(core5_subscribers(d))
    files[START_SH] = _start_script(fiveg.core_units(smfs, upf=True, database=True),
                                    before=["sysctl -qw net.ipv4.ip_forward=0"], database=True)
    return files


def ran5_files(d: Data) -> dict:
    p = d.p5
    plmn = (p["mcc"], p["mnc"])
    slices = [(1, p["sd_a"]), (1, p["sd_b"])]
    phone_a = fiveg.phone("slice_a", p["phone_a"]["imsi"], *plmn, p["phone_a"]["k"], p["phone_a"]["opc"],
                          CELL_LOCAL, [(p["dnn_a"], 1, p["sd_a"])])
    phone_b = fiveg.phone("slice_b", p["phone_b"]["imsi"], *plmn, p["phone_b"]["k"], p["phone_b"]["opc"],
                          CELL_LOCAL_B, [(p["dnn_b"], 1, p["sd_b"])],
                          checks=[fiveg.ping_check(p["dnn_b"], d.gw("pool_5b"))])
    files = {
        f"{fiveg.UERANSIM_DIR}/cell.yaml": fiveg.gnb_config(*plmn, p["nci_a"], p["tac"], CELL_LOCAL,
                                                           d.ip("ran5_bh_5"), d.ip("ran5_bh_5"),
                                                           [d.ip("core5_bh_5")], slices),
        f"{fiveg.UERANSIM_DIR}/cell5.yaml": fiveg.gnb_config(*plmn, p["nci_b"], p["tac"], CELL_LOCAL_B,
                                                            d.ip("ran5_bh_5"), d.ip("ran5_n3_5"),
                                                            [d.ip("core5_bh_5")], slices),
        PHONES_JSON: fiveg.probe_spec([phone_a, phone_b]),
        "/etc/systemd/system/sre-bench.service": _bench_unit(d.ip("ran5_n3_5")),
        **_gnb_unit("cell", fiveg.gnb_name(*plmn, p["nci_a"])),
        **_gnb_unit("cell5", fiveg.gnb_name(*plmn, p["nci_b"]))}
    files[START_SH] = _start_script(["sre-gnb-cell", "sre-gnb-cell5", "sre-bench"])
    return files


def smf5_yaml(d: Data) -> str:
    p = d.p5
    return fiveg.to_yaml(fiveg.smf_config(
        [d.pool("pool_5b", p["dnn_b"])], [(d.ip("upf5_n4_5"), [])], info=[(1, p["sd_b"], [p["dnn_b"]])],
        sbi_address=d.ip("smf5_sbi_5"), pfcp_address=d.ip("smf5_n4_5"), scp_uri=fiveg.uri(d.ip("core5_sbi_5")),
        dns=[p["dns"]], max_ue=1024))


def upf5_yaml(d: Data) -> str:
    return fiveg.to_yaml(fiveg.upf_config([d.pool("pool_5b", d.p5["dnn_b"])], d.ip("upf5_n3_5"),
                                          pfcp_address=d.ip("upf5_n4_5"), max_ue=1024))


def gnb6_yaml(d: Data, fixed: bool) -> str:
    ref, p = d.ref, d.p6
    faults = () if fixed else p["faults"]
    return fiveg.gnb_config(
        ref["mcc"], p["wrong_mnc"] if "mnc" in faults else ref["mnc"], p["nci"],
        p["wrong_tac"] if "tac" in faults else p["tac"], d.ip("gnb6_radio_6"), d.ip("gnb6_n2_6"),
        d.ip("gnb6_radio_6") if "gtp" in faults else d.ip("gnb6_n2_6"),      # 127.0.0.1 would abort nr-gnb
        [d.ip("wrong_amf_6") if "amf" in faults else d.ip("core_n2_6")], [(1, p["sd"])])


def ue6_yaml(d: Data, fixed: bool) -> str:
    ref, p = d.ref, d.p6
    faults = () if fixed else p["faults"]
    session = (p["wrong_dnn"] if "dnn" in faults else p["dnn"], 1, p["wrong_sd"] if "sd" in faults else p["sd"])
    return fiveg.ue_config(
        p["sim"]["imsi"], ref["mcc"], p["wrong_mnc"] if "plmn" in faults else ref["mnc"],
        p["wrong_key"] if "key" in faults else p["sim"]["k"], p["sim"]["op"], [d.ip("gnb6_radio_6")], [session],
        op_type="OPC" if "optype" in faults else "OP", nssai=[(1, p["sd"])])


def ue7_yaml(d: Data, concealed: bool = True) -> str:
    ref, p = d.ref, d.p7
    return fiveg.ue_config(p["sim"]["imsi"], ref["mcc"], ref["mnc"], p["sim"]["k"], p["sim"]["opc"],
                           [d.ip("ran_radio")], [(p["dnn"], 1, None)],
                           protection_scheme=1 if concealed else 0, home_public_key=p["public"],
                           home_key_id=p["key_id"])


def pool_device_cmd(d: Data, pool: str) -> str:
    """The shell text naming the interface that holds an address of a pool (a /24)."""
    prefix = ".".join(d.net(pool).split(".")[:3]).replace(".", "\\.")
    return f"$(ip -o -4 addr show | awk '$4 ~ /^{prefix}\\./ {{print $2; exit}}')"


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------

HIDDEN_FILES = {"core1": core1_files, "ran1": ran1_files, "cell2": cell2_files, "core": core_files,
                "ran": ran_files, "core5": core5_files, "ran5": ran5_files}


class NetScheme(NetScheme0):
    _machine_specs = {
        # the weights: the memory of each machine with every part solved (133 MiB for db1, 252 for core, 30
        # for a UE), on the scale of params.image_weights
        "db1": {**INIT, "color": "lightyellow", "weight": 40},
        "amf2": {**INIT, "color": "lightblue", "weight": 17},
        "gnb2": {**INIT, "color": "lightblue", "weight": 10},
        "ue3": {**INIT, "color": "palegreen", "weight": 10},
        "upf4": {**INIT, "color": "lightsalmon", "weight": 16},
        "smf5": {**INIT, "color": "plum", "weight": 17},
        "upf5": {**INIT, "color": "plum", "weight": 16},
        "gnb6": {**INIT, "color": "lightpink", "weight": 10},
        "ue6": {**INIT, "color": "lightpink", "weight": 10},
        "ue7": {**INIT, "color": "lightgrey", "weight": 10},
        "core1": {**HIDDEN, "weight": 55},
        "ran1": {**HIDDEN, "weight": 18},
        "cell2": {**HIDDEN, "weight": 13},
        "core": {**HIDDEN, "weight": 80},
        "ran": {**HIDDEN, "weight": 24},
        "core5": {**HIDDEN, "weight": 62},
        "ran5": {**HIDDEN, "weight": 20},
    }
    _network_specs = {name: {"color": "lightgrey"} for name in TOPOLOGY}
    _topology = TOPOLOGY

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("A 5G network in one page"), tag="overview")
            + tr("""
A mobile network has two halves. The **radio access network** (RAN) is made of base stations, called **gNB** in
5G, which talk to the phones over the air. The **core** (5GC) is the operator's data centre: it knows the
subscribers, authenticates them, gives them addresses and carries their packets to the data networks (the
Internet, a company network, a telephony platform). A phone is a **UE** (user equipment).

This lab is about a **5G standalone** (SA) core: everything is 5G, nothing is borrowed from a 4G core.

The core is not one program. It is a set of **network functions**, each a daemon with one job, and two kinds
of traffic that never mix:

- the **control plane**: signalling (a phone registers, asks for a session, moves);
- the **user plane**: the packets of the subscribers.

| Function | Its job |
|---|---|
| **AMF** | access and mobility: the door of the core. Every gNB and every phone talks to it; it handles registration and hands session requests to an SMF |
| **SMF** | sessions: chooses a UPF, allocates the address of the phone, programs the UPF |
| **UPF** | user plane: the router of the subscribers' packets, between the gNBs and the data networks |
| **AUSF** | authentication of the subscriber |
| **UDM** | subscriber data: computes authentication vectors, deciphers concealed identities |
| **UDR** | the repository behind UDM and PCF: here a MongoDB database |
| **PCF** | policies: quality of service, rates |
| **NSSF** | slices: which slice a phone may use |
| **NRF** | the directory: every function registers there and looks the others up |
| **SCP** | a proxy between functions: they send their requests to it, and it finds and reaches the right one |
| **BSF** | binding: remembers which PCF serves a session |

The links between these elements have names, which the standards call **reference points**:

```
 UE ---(radio)--- gNB ----- N2 (control: NGAP over SCTP) ----- AMF ---+
  :                |                                                  |  SBI: HTTP/2 between
  : N1 (NAS, sent  |                                           SMF ---+  the functions of the
  : through the    |                                            |        control plane
  : gNB to the AMF)|                                  N4 (PFCP) |
                   +------- N3 (user: GTP-U) ----------------- UPF ----- N6 ----- data network
```

| Reference point | Between | Protocol | Port |
|---|---|---|---|
| **N1** | UE and AMF | NAS (carried inside N2) | |
| **N2** | gNB and AMF | NGAP over SCTP | 38412 |
| **N3** | gNB and UPF | GTP-U over UDP | 2152 |
| **N4** | SMF and UPF | PFCP over UDP | 8805 |
| **N6** | UPF and the data network | plain IP | |
| **SBI** | the functions of the control plane | HTTP/2 (JSON) | 7777 in Open5GS |

Keep this drawing in mind: every part of the lab is one piece of it.
""")
            + info_subtitle(tr("Names and identities"), tag="identities")
            + tr("""
| Name | What it is | Example |
|---|---|---|
| **PLMN** | the operator's network: a country code (**MCC**, 3 digits) and a network code (**MNC**, 2 or 3 digits) | `999/70` |
| **IMSI** | the identity of a SIM card: MCC + MNC + a subscriber number (**MSIN**), 15 digits at most | `999700000000001` |
| **SUPI** | the 5G name of that permanent identity | `imsi-999700000000001` |
| **SUCI** | the SUPI concealed for the radio (section @@ref:suci@@) | `suci-0-999-70-0000-1-1-…` |
| **K** | the secret key of the SIM, 128 bits, known to the SIM and the operator only | 32 hexadecimal digits |
| **OP**, **OPc** | the operator's key, and its form derived for one SIM (section @@ref:subscribers@@) | 32 hexadecimal digits |
| **TAC** | tracking area code: a group of cells; with the PLMN it makes a **TAI** | `1` |
| **NCI** | NR cell identity, 36 bits; its first bits are the **gNB id** | `0x000000010` |
| **GUAMI** | the identity of an AMF: PLMN + region, set and pointer | |
| **DNN** | data network name: which network a session leads to (the APN of 4G) | `internet` |
| **S-NSSAI** | a slice: a type (**SST**, 1 = broadband) and optionally a differentiator (**SD**, 6 hexadecimal digits) | `SST 1`, `SST 1 SD 000001` |

The country codes `001` and `999` are reserved for tests and private networks: no real operator uses them.

A **PDU session** is the 5G word for a data connection of a phone: one DNN, one slice, one IP address. A phone
may hold several at once.
""")
            + info_subtitle(tr("The tools of the lab"), tag="tools")
            + tr("""
**Open5GS** is a free implementation of the core. Each function is one daemon:

| Function | Unit | Configuration | Log |
|---|---|---|---|
| AMF | `open5gs-amfd` | `/etc/open5gs/amf.yaml` | `/var/log/open5gs/amf.log` |
| SMF | `open5gs-smfd` | `/etc/open5gs/smf.yaml` | `/var/log/open5gs/smf.log` |
| UPF | `open5gs-upfd` | `/etc/open5gs/upf.yaml` | `/var/log/open5gs/upf.log` |

and the same pattern for `nrf`, `scp`, `ausf`, `udm`, `udr`, `pcf`, `nssf`, `bsf`. The files the packages
install describe a whole core on one machine: every function listens on its own loopback address
(`127.0.0.5` for the AMF, `127.0.0.4` for the SMF, `127.0.0.7` for the UPF, `127.0.0.10` for the NRF,
`127.0.0.200` for the SCP…) and the PLMN is `999/70`. A daemon reads its file when it starts:

```bash
systemctl restart open5gs-amfd        # after every change of amf.yaml
systemctl enable open5gs-amfd         # started at boot
systemctl status open5gs-amfd
tail -f /var/log/open5gs/amf.log
```

The files are YAML: the indentation is the structure, with spaces only. A daemon that cannot read its file ends
at once, and systemd starts it again every few seconds: `systemctl status open5gs-amfd` says
`activating (auto-restart)`, and `journalctl -u open5gs-amfd -n 20` shows the `Parser error` with the line of
the file (the log file does not have it).

The AMF and the SMF also answer a few questions over HTTP, on the address of the `metrics` section of their
file, in JSON:

```bash
curl -s http://127.0.0.5:9090/gnb-info | jq .     # the AMF: the gNBs it accepted
curl -s http://127.0.0.5:9090/ue-info | jq .      # the AMF: the phones it knows
curl -s http://127.0.0.4:9090/pdu-info | jq .     # an SMF: the PDU sessions it holds now
```

**UERANSIM** simulates the radio side: `nr-gnb` is a gNB, `nr-ue` a phone. The radio itself is replaced by
UDP packets between the two (port 4997), everything above is the real protocol stack.

| Program | Unit | Configuration |
|---|---|---|
| `nr-gnb` | `ueransim-gnb` | `/etc/ueransim/gnb.yaml` |
| `nr-ue` | `ueransim-ue` | `/etc/ueransim/ue.yaml` |

`journalctl -u ueransim-gnb -f` shows what the gNB does. `nr-cli` asks a running gNB or phone, on its own
machine:

```bash
nr-cli --dump                                   # the names of the nodes running here
nr-cli UERANSIM-gnb-999-70-1 -e info            # a gNB: its identity and its addresses
nr-cli UERANSIM-gnb-999-70-1 -e amf-list        # the AMFs it was given, each with an id
nr-cli UERANSIM-gnb-999-70-1 -e 'amf-info 2'    # that AMF: state: CONNECTED once the NG Setup is accepted
nr-cli UERANSIM-gnb-999-70-1 -e ue-list
nr-cli imsi-999700000000001 -e status           # a phone: registered?
nr-cli imsi-999700000000001 -e ps-list          # its PDU sessions
```

Four behaviours of the simulator matter in this lab:

- a gNB tries its AMF **once**, when it starts. If the AMF does not answer or refuses, the gNB stays up
  without AMF and never tries again: `systemctl restart ueransim-gnb` once the cause is fixed;
- a gNB whose AMF restarts loses it and does not come back either: restart the gNB after its AMF;
- to know whether a gNB has its AMF, ask `amf-info`: the `is-ngap-up` line of `-e status` becomes `true` at
  the first accepted NG Setup and stays `true` when the AMF goes away;
- a phone whose registration is refused stops trying as well: `systemctl restart ueransim-ue`.

**tshark** reads every protocol of the lab: `ngap`, `nas-5gs`, `pfcp`, `gtp`, and the simulated radio (`rls`).
A capture shows only what happens while it runs: start it, then make things happen in another terminal.
""")
            + info_subtitle(tr("Subscribers"), tag="subscribers")
            + tr("""
The operator knows a SIM card by a document in its database. Open5GS keeps it in MongoDB, database `open5gs`,
collection `subscribers`. The script `open5gs-dbctl` writes these documents:

```bash
open5gs-dbctl showfiltered                                   # IMSI, K, OPc, DNN and address of each subscriber
open5gs-dbctl showpretty                                     # the whole documents
open5gs-dbctl add 999700000000001 <K> <OPc>                  # DNN internet, slice SST 1
open5gs-dbctl add_ue_with_apn 999700000000001 <K> <OPc> web  # another DNN
open5gs-dbctl add_ue_with_slice 999700000000001 <K> <OPc> web 1 000001    # DNN, SST, SD
open5gs-dbctl static_ip 999700000000001 10.45.0.50           # always this address
open5gs-dbctl ambr_speed 999700000000001 50 2 10 2           # 50 Mbit/s down, 10 Mbit/s up
open5gs-dbctl remove 999700000000001
open5gs-dbctl help
```

In `ambr_speed`, each rate is a value and a unit: `0` bit/s, `1` kbit/s, `2` Mbit/s, `3` Gbit/s. The **AMBR**
(aggregate maximum bit rate) is the ceiling of what a subscriber may send and receive; a new subscriber gets
1 Gbit/s each way.

A static address is given as it is written, without a look at who else holds it. An operator therefore keeps a
part of each pool for the static addresses, away from those the SMF hands out by itself (the `range` of a pool
in `smf.yaml`). The static addresses of this lab are in such a reserved part.

A document looks like this (shortened), here after `static_ip` and `ambr_speed`:

```javascript
{
  imsi: '999700000000001',
  security: { k: '465B5CE8…', op: null, opc: 'E8ED289D…', amf: '8000' },
  ambr: { downlink: { value: 50, unit: 2 }, uplink: { value: 10, unit: 2 } },
  slice: [ {
    sst: 1, default_indicator: true,
    session: [ { name: 'internet', type: 3,
                 ambr: { downlink: { value: 50, unit: 2 }, uplink: { value: 10, unit: 2 } },
                 ue: { ipv4: '10.45.0.50' } } ]
  } ]
}
```

A slice with a differentiator has `sd: '000001'` beside its `sst`.

`mongosh` is the shell of the database, for what the script does not do:

```bash
mongosh --quiet open5gs --eval 'db.subscribers.find({imsi: "999700000000001"}, {security: 1})'
mongosh --quiet open5gs --eval 'db.subscribers.updateOne({imsi: "999700000000001"}, {$set: {"security.amf": "8000"}})'
```

**OP or OPc?** The authentication algorithm (Milenage) mixes the key K of the SIM with a key of the operator.
**OP** is that key, the same for every SIM of the operator. **OPc** is derived from OP and K
(OPc = AES(K, OP) xor OP): it is different on each SIM, and it is what a SIM usually stores, so that
opening one SIM does not give the operator's key. A subscriber document holds one or the other: `opc` with
`op: null`, or `op` with `opc: null`. Both sides must agree on which of the two a value is: an OP stored as an
OPc gives a wrong result, and the authentication fails exactly as with a wrong K.

The core reads the database when a phone registers: a change applies to the next registration, without
restarting anything.
""")
            + info_subtitle(tr("N2: a gNB and its AMF"), tag="n2")
            + tr("""
A gNB opens an **SCTP** association to the AMF (port 38412) and sends an **NG Setup Request**: who it is (its
global gNB id, its name), and for each tracking area it serves, the PLMNs and the slices it offers. The AMF
answers:

- **NG Setup Response** (its name, its GUAMI, the PLMNs and slices it supports) when it serves that PLMN, that
  tracking area and at least one of those slices;
- **NG Setup Failure** otherwise, with a cause. Open5GS gives the same cause, `unknown-PLMN-or-SNPN`, for a
  PLMN and for a tracking area it does not serve.

The AMF's side, in `/etc/open5gs/amf.yaml`:

```yaml
amf:
  ngap:
    server:
      - address: 192.0.2.5          # where the gNBs connect (N2)
  guami:
    - plmn_id:
        mcc: 999
        mnc: 70
      amf_id:
        region: 2
        set: 1
  tai:
    - plmn_id:
        mcc: 999
        mnc: 70
      tac: [1, 2]                   # one value, or a list
  plmn_support:
    - plmn_id:
        mcc: 999
        mnc: 70
      s_nssai:
        - sst: 1
  amf_name: open5gs-amf0
```

The PLMN is written three times: the identity of the AMF (`guami`), the tracking areas it serves (`tai`) and
the slices it supports (`plmn_support`). The rest of the file (`sbi`, `metrics`, `security`, `time`…) can stay
as it is. The log tells where the AMF listens (`ngap_server() [192.0.2.5]:38412`) and each gNB that connects
(`gNB-N2 accepted[192.0.2.10]`: the SCTP association, before the NG Setup is judged).

The gNB's side, in `/etc/ueransim/gnb.yaml`:

```yaml
mcc: '999'
mnc: '70'
nci: '0x000000010'    # the cell identity, 36 bits
idLength: 32          # how many of its first bits are the gNB id
tac: 1
linkIp: 192.0.2.10    # the simulated radio: where the phones reach this gNB
ngapIp: 192.0.2.10    # its N2 address
gtpIp: 192.0.2.10     # its N3 address: where the UPF sends the packets for its phones
amfConfigs:
  - address: 192.0.2.5
    port: 38412
slices:
  - sst: 1
ignoreStreamIds: true
```

With `idLength: 32` the gNB id is the cell identity without its last hexadecimal digit: `0x000000010` gives
gNB id `0x00000001`. UERANSIM names the node `UERANSIM-gnb-<mcc>-<mnc>-<gNB id>`, the three as decimal numbers:
`UERANSIM-gnb-999-70-1`.

What the gNB's journal says:

| Message | Meaning |
|---|---|
| `NG Setup procedure is successful` | the AMF accepted this gNB |
| `SCTP could not connect: Connection refused` | a machine is at the address of `amfConfigs`, and no AMF listens there on port 38412 |
| nothing after `Trying to establish SCTP connection...`, and `nr-cli` answers `unable process command` | nobody is at that address: the gNB waits |
| `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN` | the AMF does not serve the PLMN or the tracking area of this gNB |

The AMF's log is more precise than the cause it sends: after `NG-Setup failure:` it says
`globalGNB_ID PLMN-ID is foreign` or `Cannot find Served TAI. Check 'amf.tai' configuration`.

To see what happens on N2, on the AMF's machine:

```bash
tshark -i eth0 -f sctp -Y ngap                                   # one line per NGAP message
tshark -i eth0 -f sctp -Y 'ngap.procedureCode == 21' -V          # the NG Setup messages, decoded
cat /proc/net/sctp/eps                                           # the SCTP sockets that listen
cat /proc/net/sctp/assocs                                        # the SCTP associations
```
""")
            + info_subtitle(tr("Registration and PDU sessions"), tag="registration")
            + tr("""
When a phone is switched on:

1. it finds a cell of its PLMN and sends a **Registration Request** with its identity (a SUCI) and the slices
   it wants;
2. the core **authenticates** it (5G-AKA): the UDM computes a challenge from K and OPc, the AMF sends it, the
   SIM checks that the network knows its key (the `AUTN` value) and answers; each side has proven itself to the
   other;
3. the phone and the AMF start **ciphering and integrity** (security mode);
4. the AMF reads the subscription, checks the slices and sends **Registration Accept**.

The phone is now registered, without any address. For each data network it wants, it asks for a **PDU
session**: a DNN and a slice. The AMF finds an SMF for that slice and DNN, the SMF checks the subscription,
chooses a UPF, takes an address in the pool of the DNN (or the static address of the subscriber), programs the
UPF over N4, and the gNB and the UPF open a tunnel between them (N3). The phone receives its address.

The phone's side, in `/etc/ueransim/ue.yaml`:

```yaml
supi: 'imsi-999700000000001'
mcc: '999'
mnc: '70'
key: '465B5CE8B199B49FAA5F0A2EE238A6BC'
op: 'E8ED289DEBA952E4283B54E88E6183CA'
opType: 'OPC'                 # what the value of op is: 'OPC' or 'OP'
gnbSearchList:
  - 192.0.2.10                # the linkIp of the gNBs to try
sessions:
  - type: 'IPv4'
    apn: 'internet'           # the DNN
    slice:
      sst: 1
configured-nssai:             # the slices the phone knows for this PLMN
  - sst: 1
```

A slice with a differentiator is written `sst: 1` and `sd: 0x000001` (a number, without quotes), in the
session and in `configured-nssai`. Each entry of `sessions` is a PDU session the phone asks for by itself once
registered; the other keys of the file can stay as they are.

For each session `nr-ue` creates an interface `uesimtun0`, `uesimtun1`… with the address it received, and a
routing rule that sends what comes **from** that address through the tunnel:

```bash
nr-cli imsi-999700000000001 -e status       # mm-state: MM-REGISTERED/NORMAL-SERVICE
nr-cli imsi-999700000000001 -e ps-list      # state, apn, address of each session
ip -br addr show                            # uesimtun0, uesimtun1
ping -I uesimtun0 10.45.0.1                 # through one session
curl --interface uesimtun0 http://198.51.100.80/
ip route add 198.51.100.0/24 dev uesimtun0  # this network through that session, for every program
```

The interfaces and the routes through them disappear when the phone stops: after a restart of `ueransim-ue`
the routes are to be set again.

When something goes wrong, the phone's journal (`journalctl -u ueransim-ue`) tells where:

| Message of the phone | Usual meaning |
|---|---|
| `PLMN selection failure, no cells in coverage` | no gNB answers at the addresses of `gnbSearchList` |
| `No PLMN could be selected`, then `LIMITED-SERVICE` | a cell answers, with another PLMN than the phone's |
| `AUTN validation MAC mismatch`, `Authentication Reject received` | the SIM and the database disagree on K, or on OP / OPc |
| `Initial Registration failed [FIVEG_SERVICES_NOT_ALLOWED]` | the core does not know this subscriber |
| `MM status received with cause [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]`, the session stays `PS-ACTIVE-PENDING` | the DNN or the slice of the session is not in the subscription |
| `PDU Session Establishment Reject received [NETWORK_FAILURE]` | the SMF of this DNN has no UPF |
| `SM forwarding failure … cause[PAYLOAD_NOT_FORWARDED]` | the AMF found no SMF for this slice and DNN |
""")
            + info_subtitle(tr("The user plane"), tag="user-plane")
            + tr("""
The UPF is a router with three sides:

- **N3**, towards the gNBs: the packets of a phone travel inside **GTP-U** (UDP port 2152). Each direction of
  each session has a tunnel identifier (**TEID**); the outer addresses are those of the gNB and the UPF, the
  inner packet is the phone's;
- **N6**, towards the data network: plain IP, from and to the addresses of the pool;
- **N4**, towards its SMF: **PFCP** (UDP port 8805). The SMF first sets up an **association** with the UPF,
  kept alive by heartbeats, then for each PDU session a **Session Establishment** that tells the UPF the
  address of the phone and the rules to apply (what to detect, where to forward), and a **Session
  Modification** once the gNB's end of the tunnel is known.

In `/etc/open5gs/upf.yaml`:

```yaml
upf:
  pfcp:
    server:
      - address: 192.0.2.7           # N4: where its SMF reaches it
  gtpu:
    server:
      - address: 198.51.100.7        # N3: where the gNBs send the tunnels
  session:
    - subnet: 10.45.0.0/16           # the pool of the phones
      gateway: 10.45.0.1
      dnn: internet
```

The UPF hands the inner packets to the kernel through a TUN interface, **`ogstun`**. It does not create nor
configure it: `systemd-networkd` does, from two files of `/etc/systemd/network/`. `99-open5gs.netdev` creates
the interface; `99-open5gs.network` gives it the gateway address of each pool:

```ini
[Match]
Name=ogstun

[Network]
Address=10.45.0.1/16

[Link]
MTUBytes=1400
RequiredForOnline=false
```

```bash
systemctl restart systemd-networkd     # after a change of these files
systemctl restart open5gs-upfd
ip -br addr show ogstun                # UP, with its address
```

The interface is `DOWN`, without address, as long as no UPF has opened it. The shipped file also carries an
IPv6 address and the routes of the default pool, which are not needed.

Then the machine is an ordinary Linux router between `ogstun` and N6: it needs IP forwarding
(`sysctl -w net.ipv4.ip_forward=1`), and when the data network has no route back to the pool, a source NAT on
the N6 interface, in a table of your own:

```bash
nft add table ip upf_nat
nft 'add chain ip upf_nat postrouting { type nat hook postrouting priority 100 ; }'
nft add rule ip upf_nat postrouting ip saddr 10.45.0.0/16 oifname eth2 masquerade
```

The pool, the gateway and the DNN are also written in the SMF (`session:` of `smf.yaml`): the SMF chooses the
addresses, the UPF routes them, and both must describe the same pool.

To look at it, on the UPF's machine:

```bash
ss -lun                                              # 8805 and 2152 on the right addresses
grep -e associated -e IPv4 /var/log/open5gs/upf.log  # its SMF, then each session with the phone's address
tshark -i eth0 -f 'udp port 8805'                    # N4
tshark -i eth0 -f 'udp port 8805' -Y 'pfcp.msg_type == 50' -V    # a Session Establishment Request, decoded
tshark -i eth0 -f 'udp port 8805' -Y 'pfcp.msg_type == 50' -T fields -e pfcp.ue_ip_addr_ipv4 -e pfcp.apn_dnn
tshark -i eth1 -f 'udp port 2152'                    # N3: tshark decodes the inner packet too
tshark -i eth1 -f 'udp port 2152' -Y http.request -T fields -e ip.src -e gtp.teid -e http.request.uri
```

With `-T fields`, a field that exists twice in a packet (the outer and the inner `ip.src`) is printed as two
values separated by a comma: the outer one first.
""")
            + info_subtitle(tr("Slices"), tag="slices")
            + tr("""
A **slice** is a logical network inside the operator's network, with its own functions if the operator wants:
a slice for the public, one for a plant, one for connected objects. It is named by its S-NSSAI (SST, SD) and the
name
appears at every stage:

| Where | What it says |
|---|---|
| the gNB (`slices:`) | the slices this cell offers |
| the AMF (`plmn_support.s_nssai`) | the slices this AMF serves |
| the NSSF | which slices exist and who serves them |
| the subscriber (`slice:` of the document) | the slices this SIM may use, with their DNNs |
| the phone (`configured-nssai`, the `slice` of each session) | what it asks for |
| the SMF (`info:`) | the slices and DNNs this SMF takes |

The last line is how a session reaches the right SMF. Every function registers a **profile** in the NRF. When
a phone asks for a session, the AMF asks: *an SMF for this slice and this DNN?* The profile of an SMF tells
what it takes, from the `info` section of `smf.yaml`:

```yaml
smf:
  sbi:
    server:
      - address: 192.0.2.4            # where the other functions reach this SMF
        port: 7777
    client:
      scp:
        - uri: http://192.0.2.200:7777    # the SCP it sends its own requests to
  pfcp:
    server:
      - address: 198.51.100.4         # N4, its side
    client:
      upf:
        - address: 198.51.100.7       # N4, its UPF
  session:
    - subnet: 10.46.0.0/16
      gateway: 10.46.0.1
      dnn: robots
  dns:
    - 9.9.9.9
  mtu: 1400
  info:
    - s_nssai:
        - sst: 1
          sd: 000002
          dnn:
            - robots
```

**An SMF without `info` registers a profile that names no slice**: it is a candidate for every session of the
network, those of the other slices included, and which candidate gets a session is no longer the operator's
choice. An SMF meant for one slice always says so. In the Open5GS files, an SD is written as six hexadecimal
digits without quotes (`sd: 000002`).

The log of an SMF tells what it does: `NF registered` (its profile is in the NRF),
`Retry association with peer failed [198.51.100.7]:8805` (its UPF does not answer on N4), and for each session
it creates a line `UE SUPI[imsi-…] DNN[robots] IPv4[10.46.0.2]`.

With an SCP, a function needs to reach one address only: it sends every request to the SCP, which asks the NRF
and forwards. That is why `smf.yaml` names the SCP and not the NRF. The functions that call the SMF back (the
AMF, the PCF) reach it on the address of its `sbi.server`, which must therefore be an address they can route
to, not a loopback one, when the SMF is on a machine of its own.

The other sections of the file (`gtpc`, `gtpu`, `metrics`, `freeDiameter`) are for 4G or for statistics and
can stay as they are.
""")
            + info_subtitle(tr("Hiding the identity of the subscriber"), tag="suci")
            + tr("""
In 2G, 3G and 4G a phone sends its IMSI in clear the first time it registers: anybody listening to the radio
(an *IMSI catcher*) learns who is there. 5G closes this: the phone sends a **SUCI**, its identity ciphered
with a **public key of the home network**. Only the UDM, which holds the private key, can read it.

```
suci-0-999-70-0000-1-1-<ciphered subscriber number>
       |____|  |   | |
        PLMN   |   | +-- the identifier of the home network key that was used
               |   +---- the protection scheme: 0 none, 1 profile A, 2 profile B
               +-------- the routing indicator
```

The PLMN stays readable (the visited network must know where to send the request); the subscriber number
(MSIN) does not. With scheme `0` (*null scheme*) nothing is ciphered and the SUCI is the IMSI in another
notation: `suci-0-999-70-0000-0-0-0000000001`.

- **Profile A** uses the curve X25519, **profile B** the curve secp256r1. The phone draws a fresh key pair for
  every SUCI, so two SUCIs of the same SIM look unrelated.
- The operator may have several keys; each has an identifier, stored on the SIM with the public key.

In the phone's file:

```yaml
protectionScheme: 1                  # 0: null scheme, 1: profile A, 2: profile B
homeNetworkPublicKey: '5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650'
homeNetworkPublicKeyId: 1
routingIndicator: '0000'
```

A phone that ciphers with a key the UDM does not hold under that identifier cannot be identified: its
registration is refused, as for an unknown subscriber (`FIVEG_SERVICES_NOT_ALLOWED`).

The SUCI is in the Registration Request, which a capture of the simulated radio shows on the phone's machine:

```bash
tshark -i eth0 -f 'udp port 4997' -Y nas-5gs -V | grep -A7 'Type of identity: SUCI'
```

With the null scheme the lines `Protection scheme Id: NULL scheme (0)` and `MSIN:` give the subscriber number
to whoever listens; with profile A they are `Protection scheme Id: ECIES scheme profile A (1)`, the identifier
of the key and a `Scheme output` that changes at every registration.
""")
            + info_subtitle(tr("Finding what is wrong"), tag="troubleshooting")
            + tr("""
A phone that "does not work" stops at one of four stages. Find the first one that fails, and look there only:
everything after it fails as a consequence.

| Stage | How to check | Where the cause shows |
|---|---|---|
| 1. the gNB is accepted by the AMF | `nr-cli <gnb> -e amf-list`, then `-e 'amf-info <id>'`: `state: CONNECTED` | `journalctl -u ueransim-gnb`, `nr-cli <gnb> -e info` |
| 2. the phone is registered | `nr-cli <ue> -e status`: `MM-REGISTERED` | `journalctl -u ueransim-ue` |
| 3. the session is active | `nr-cli <ue> -e ps-list`: `PS-ACTIVE` and an address | `journalctl -u ueransim-ue` |
| 4. packets go through | `ping -I uesimtun0 <gateway of the pool>` | `nr-cli <gnb> -e info`, the routes of the gNB's machine |

Typical causes, stage by stage (the messages are in sections @@ref:n2@@ and @@ref:registration@@):

1. the gNB cannot reach the AMF (a wrong address), or the AMF refuses its NG Setup: a PLMN or a tracking area
   it does not serve, no slice in common;
2. the phone finds no cell of its PLMN, the core does not know its IMSI, or the keys differ (K, an OP taken
   for an OPc);
3. the DNN or the slice of the session is not what the subscription allows;
4. the session is there but the tunnel is not: the N3 address the gNB announces (`gtpIp`, shown as `gtp-ip` by
   `-e info`) is not one the UPF can reach, or the gNB cannot reach the UPF. The session is `PS-ACTIVE`, with an
   address, and nothing comes back.

After each fix, restart what you fixed (a gNB after a change of its file or a restart of its AMF, a phone after
a change of its file or a refusal) and check the stage again before going to the next. A phone that was
registered finds its cell again by itself when the gNB restarts.
""")
        )

    def _network(self):
        d = self.data
        machines: dict = {}
        for net_name, members in TOPOLOGY.items():
            for machine, index in members.items():
                machines.setdefault(machine, {})[index] = net_name
        for machine, by_index in machines.items():
            entry = []
            for index in range(max(by_index) + 1):
                net_name = by_index[index]
                attribute = machine if len(by_index) == 1 else f"{machine}_{net_name}"
                routes = []
                if (machine, net_name) == ("gnb6", "n2_6"):
                    # the N3 address of the UPF of the operator is behind its N2 address
                    routes.append((IPv4Network(f"{d.ip('core_bh')}/32"), d.ips.core_n2_6))
                entry.append(([getattr(d.ips, attribute)], routes))
            set_net_config_entry(net_scheme=self, machine_name=machine, nc_entry=entry)

    @sre_state(user_allowed=False)
    def initial(self):
        d = self.data
        self._network()
        for machine in self._machine_specs:
            self.cmd(machine, WAIT_FOR_SYSTEMD_CMD, timeout=60)
        for machine, builder in HIDDEN_FILES.items():
            fiveg.install_probe(self, machine)
            fiveg.write_files(self, machine, builder(d))
        # part 1: the database of the operator, with the subscribers it already has
        self.file("db1", fiveg.MONGOD_CONF, fiveg.mongod_conf(["127.0.0.1", d.ip("db1_db_1")]))
        self.file("db1", fiveg.SUBSCRIBERS_JS, fiveg.subscribers_js(db1_subscribers(d)))
        self.cmd("db1", f"systemctl enable -q --now mongod; {fiveg.load_subscribers_cmd()}; "
                        f"rm -f {fiveg.SUBSCRIBERS_JS}", timeout=120)
        # part 4: forwarding is the student's work, whatever the engine gives a machine at start
        self.cmd("upf4", "sysctl -qw net.ipv4.ip_forward=0")
        # part 6: a cell and a phone that were configured in a hurry
        self.file("gnb6", fiveg.GNB_CONFIG, gnb6_yaml(d, fixed=False))
        self.file("ue6", fiveg.UE_CONFIG, ue6_yaml(d, fixed=False))
        self.cmd("gnb6", f"systemctl enable -q --now {fiveg.GNB_UNIT}")
        self.cmd("ue6", f"systemctl enable -q --now {fiveg.UE_UNIT}")
        for machine in HIDDEN_FILES:
            self.cmd(machine, f"sh {START_SH} > /var/log/sre-5g-start.log 2>&1", timeout=150)

    # ---- the solutions

    def _solve_part1(self):
        for command in part1_commands(self.data):
            self.cmd("db1", command, timeout=60)

    def _solve_part2(self):
        d = self.data
        self.file("amf2", fiveg.config_path("amf"), amf2_yaml(d))
        self.cmd("amf2", f"systemctl enable -q {fiveg.unit('amf')}; systemctl restart {fiveg.unit('amf')}; sleep 2")
        self.file("gnb2", fiveg.GNB_CONFIG, gnb2_yaml(d), step=2)
        self.cmd("gnb2", f"systemctl enable -q {fiveg.GNB_UNIT}; systemctl restart {fiveg.GNB_UNIT}", step=2)
        # the colleague's cell asks again by itself: the state ends once the AMF has both
        self.cmd("amf2", fiveg.wait_gnbs_cmd(2), step=3, timeout=60)

    def _solve_part3(self):
        d = self.data
        self.file("ue3", fiveg.UE_CONFIG, ue3_yaml(d))
        self.cmd("ue3", f"systemctl enable -q {fiveg.UE_UNIT}; systemctl restart {fiveg.UE_UNIT}; sleep 1; "
                        + fiveg.wait_ue_routes_cmd(2), timeout=60)
        for pool, network in (("pool_3a", "dn_3a"), ("pool_3b", "dn_3b")):
            self.cmd("ue3", f"ip route replace {d.net(network)} dev {pool_device_cmd(d, pool)}")

    def _solve_part4(self):
        d = self.data
        self.file("upf4", fiveg.config_path("upf"), upf4_yaml(d))
        self.file("upf4", fiveg.TUN_NETWORK, tun_network(d, "pool_4"))
        self.cmd("upf4", f"systemctl enable -q {fiveg.unit('upf')}; systemctl restart systemd-networkd; sleep 1; "
                         + _restart_upf_cmd(), timeout=60)
        self.cmd("upf4", "sysctl -qw net.ipv4.ip_forward=1")
        self.cmd("upf4", f"nft delete table ip {NAT_TABLE} 2>/dev/null; true")
        for command in nat_commands(d):
            self.cmd("upf4", command)

    def _solve_part5(self):
        d = self.data
        self.file("upf5", fiveg.config_path("upf"), upf5_yaml(d))
        self.file("upf5", fiveg.TUN_NETWORK, tun_network(d, "pool_5b"))
        self.cmd("upf5", f"systemctl enable -q {fiveg.unit('upf')}; systemctl restart systemd-networkd; sleep 1; "
                         + _restart_upf_cmd(), timeout=60)
        self.file("smf5", fiveg.config_path("smf"), smf5_yaml(d))
        self.cmd("smf5", f"systemctl enable -q {fiveg.unit('smf')}; "
                         + fiveg.wait_log_cmd(fiveg.log_path("smf"), "NF registered",
                                              f"systemctl restart {fiveg.unit('smf')}"), timeout=60)

    def _solve_part6(self):
        d = self.data
        self.file("gnb6", fiveg.GNB_CONFIG, gnb6_yaml(d, fixed=True))
        self.cmd("gnb6", f"systemctl restart {fiveg.GNB_UNIT}; sleep 3")
        self.file("ue6", fiveg.UE_CONFIG, ue6_yaml(d, fixed=True), step=2)
        self.cmd("ue6", f"systemctl restart {fiveg.UE_UNIT}; {fiveg.wait_registered_cmd()}", step=2, timeout=60)

    def _solve_bonus_suci(self):
        self.file("ue7", fiveg.UE_CONFIG, ue7_yaml(self.data))
        self.cmd("ue7", f"systemctl enable -q {fiveg.UE_UNIT}; systemctl restart {fiveg.UE_UNIT}; "
                        + fiveg.wait_registered_cmd(), timeout=60)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the SIM cards in the database of db1)",
                                                  fr="Partie 1 : solution (les cartes SIM dans la base de données "
                                                     "de db1)"))
    def solve_part1(self):
        self._solve_part1()

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the AMF of amf2, the gNB of gnb2, the form)",
                                                  fr="Partie 2 : solution (l'AMF de amf2, le gNB de gnb2, "
                                                     "le formulaire)"))
    def solve_part2(self):
        self._solve_part2()

    @sre_state(user_allowed=False,
               description=tr("Part 3: solution (the UE of ue3, its two sessions and routes, the form)",
                              fr="Partie 3 : solution (l'UE de ue3, ses deux sessions et ses routes, le formulaire)"))
    def solve_part3(self):
        self._solve_part3()

    @sre_state(user_allowed=False,
               description=tr("Part 4: solution (the UPF of upf4, ogstun, the source NAT, the form)",
                              fr="Partie 4 : solution (l'UPF de upf4, ogstun, le NAT source, le formulaire)"))
    def solve_part4(self):
        self._solve_part4()

    @sre_state(user_allowed=False, description=tr("Part 5: solution (the SMF of smf5 and the UPF of upf5)",
                                                  fr="Partie 5 : solution (le SMF de smf5 et l'UPF de upf5)"))
    def solve_part5(self):
        self._solve_part5()

    @sre_state(user_allowed=False, description=tr("Part 6: solution (the three faults of gnb6 and ue6 repaired)",
                                                  fr="Partie 6 : solution (les trois pannes de gnb6 et ue6 "
                                                     "réparées)"))
    def solve_part6(self):
        self._solve_part6()

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the concealed identity of ue7)",
                                                  fr="Bonus : solution (l'identité dissimulée de ue7)"))
    def solve_bonus_suci(self):
        self._solve_bonus_suci()

    @sre_state(user_allowed=False,
               description=tr("Reference solution: the six parts and the bonus, forms filled.",
                              fr="Solution de référence : les six parties et le bonus, formulaires remplis."))
    def final(self):
        """Every grade element at its maximum, bonus included (the forms through cheat_answers)."""
        self._solve_part1()
        self._solve_part2()
        self._solve_part3()
        self._solve_part4()
        self._solve_part5()
        self._solve_part6()
        self._solve_bonus_suci()


GNB_COMMANDS = ("info",)
UE_COMMANDS = ("status", "ps-list")


def _first_line(output) -> str:
    lines = (output or "").strip().splitlines()
    return lines[0].strip() if lines else ""


def _same_number(answer: str, expected: int) -> bool:
    """A number typed in decimal or in hexadecimal (with or without 0x)."""
    text = (answer or "").strip().lower().replace(" ", "").replace(":", "")
    for base in (10, 16):
        try:
            if int(text[2:] if base == 16 and text.startswith("0x") else text, base) == expected:
                return True
        except ValueError:
            pass
    return False


def _same_plmn(shown, mcc: str, mnc: str) -> bool:
    parts = str(shown or "").split("/")
    try:
        return len(parts) == 2 and int(parts[0]) == int(mcc) and int(parts[1]) == int(mnc)
    except ValueError:
        return False


def _session_in(result: dict, dnn: str, pool) -> dict:
    """The active session of a phone of the probe on *dnn* with an address of *pool*, or {}."""
    if not result.get("registered"):
        return {}
    session = fiveg.session_of(result.get("sessions") or [], dnn)
    return session if session and fiveg.in_pool(session.get("address"), pool) else {}


def _by_language(text: TranslatedText, **values) -> TranslatedText:
    """*text* (a tr() text) formatted with *values*; a dict value gives one value per language (the lines of a
    list built here: a new language of the lab needs its entry)."""
    return TranslatedText({lang: version.format(**{k: v[lang] if isinstance(v, dict) else v
                                                  for k, v in values.items()})
                           for lang, version in text.items()})


def fault_texts(d: Data) -> dict:
    """What is wrong in part 6 of this instance: fault -> (machine, the wrong line, the right line)."""
    ref, p = d.ref, d.p6
    return {
        "mnc": ("gnb6", f"mnc: '{p['wrong_mnc']}'", f"mnc: '{ref['mnc']}'"),
        "tac": ("gnb6", f"tac: {p['wrong_tac']}", f"tac: {p['tac']}"),
        "amf": ("gnb6", f"address: {d.ip('wrong_amf_6')}", f"address: {d.ip('core_n2_6')}"),
        "key": ("ue6", f"key: '{p['wrong_key']}'", f"key: '{p['sim']['k']}'"),
        "optype": ("ue6", "opType: 'OPC'", "opType: 'OP'"),
        "plmn": ("ue6", f"mnc: '{p['wrong_mnc']}'", f"mnc: '{ref['mnc']}'"),
        "dnn": ("ue6", f"apn: '{p['wrong_dnn']}'", f"apn: '{p['dnn']}'"),
        "sd": ("ue6", f"sd: 0x{p['wrong_sd']}", f"sd: 0x{p['sd']}"),
        "gtp": ("gnb6", f"gtpIp: {d.ip('gnb6_radio_6')}", f"gtpIp: {d.ip('gnb6_n2_6')}"),
    }


class Grade(Grade0):
    def grade(self):
        d = self.get_data()
        p1, p2, ref, p3, p4, p5, p6, p7 = d.p1, d.p2, d.ref, d.p3, d.p4, d.p5, d.p6, d.p7
        amf_unit, upf_unit = fiveg.unit("amf"), fiveg.unit("upf")
        bench = bench_url(d, "ran1_test_1")
        node3, node6, node7 = (fiveg.ue_name(p["sim"]["imsi"]) for p in (p3, p6, p7))
        neighbour_id = fiveg.gnb_id(p2["nci_b"])

        # ---- the tests, registered on every pass
        phones1 = fiveg.get_probe(self, "ran1", PHONES_JSON)
        amf2 = fiveg.get_sections(self, "amf2", {"units": fiveg.units_cmd([amf_unit]),
                                                 "eps": "cat /proc/net/sctp/eps"})
        gnb2 = fiveg.get_nodes(self, "gnb2", GNB_COMMANDS, amf_info=True)
        cell2 = fiveg.get_nodes(self, "cell2", GNB_COMMANDS, amf_info=True)
        ue3 = fiveg.get_nodes(self, "ue3", UE_COMMANDS)
        word3a, _ = self.test("ue3", f"curl -s -m 3 http://{d.ip('dn_3a')}/", timeout=10, allow_error=True)
        word3b, _ = self.test("ue3", f"curl -s -m 3 http://{d.ip('dn_3b')}/", timeout=10, allow_error=True)
        upf_commands = {"units": fiveg.units_cmd([upf_unit]), "udp": "ss -lunp",
                        "tun": f"ip -j addr show dev {fiveg.TUN_DEVICE}"}
        upf4 = fiveg.get_sections(self, "upf4", upf_commands)
        phones4 = fiveg.get_probe(self, "ran", PHONES_JSON)
        nrf5, _ = self.test("core5", fiveg.nrf_cmd("SMF"), timeout=20, allow_error=True)
        upf5 = fiveg.get_sections(self, "upf5", upf_commands)
        phones5 = fiveg.get_probe(self, "ran5", PHONES_JSON)
        gnb6 = fiveg.get_nodes(self, "gnb6", GNB_COMMANDS, amf_info=True)
        ue6 = fiveg.get_nodes(self, "ue6", UE_COMMANDS)
        device6 = pool_device_cmd(d, "pool_6")
        _, ping6 = self.test("ue6", f"D={device6}; [ -n \"$D\" ] && "
                             + fiveg.ping_through_cmd("$D", d.gw("pool_6")), timeout=15, allow_error=True)
        ue7 = fiveg.get_nodes(self, "ue7", UE_COMMANDS)
        seen = fiveg.get_info(self, "core", "ue-info")

        # ---- the session
        self.question_dummy(
            title=tr("How the lab works"),
            hash="5c1e0f7a9b2d4e63",
            description=tr("""
This lab is a 5G standalone network cut into **seven independent pieces**: six parts and a bonus, to do in any
order. Each piece has its own machines, its own operator and its own values, given in its question. The rest of
each network (the other functions of the core, cells, test phones, data networks) runs on machines you cannot
open, already configured: you see them as an operator sees a partner, through what they send you.

| Question | You work on | What you build |
|---|---|---|
| I (part 1) | `db1` | the subscribers of an operator |
| II (part 2) | `amf2`, `gnb2` | an AMF and its first cell (N2) |
| III (part 3) | `ue3` | a phone with two PDU sessions |
| IV (part 4) | `upf4` | a UPF between N4, N3 and N6 |
| V (part 5) | `smf5`, `upf5` | the SMF and the UPF of a second slice |
| VI (part 6) | `gnb6`, `ue6` | a cell and a phone to repair |
| VII (bonus) | `ue7` | a phone that hides its identity |

The digit at the end of a machine's name is its part.

**Every machine starts with the files its packages install** (the PLMN `999/70` and the loopback addresses of
Open5GS, the sample files of UERANSIM) and nothing running. Two exceptions: the database of `db1` runs, and the
two machines of part 6 are configured and started, wrongly.

**Three habits for the whole lab** (section @@ref:tools@@):

- a daemon reads its file when it starts: `systemctl restart <unit>` after each change;
- a simulated gNB or phone tries once: restart it after you repaired what stopped it, the gNB before the phone;
- read the journal or the log of what you just started before going further.

**The evaluation** switches the hidden test phones on, looks at what they get, and reads the state of your
machines. What counts is what works when it runs, not the commands you typed. Run it as often as you like: each
line of its table is one thing that works or not.
""")
            + instructor(tr("""
**Instructor's notes.** Seven hidden machines carry what the students do not build: `core1` and `ran1`
(part 1: a whole core whose UDR and PCF read the database of `db1`, a cell, the five test phones and their
bench), `cell2` (part 2: the colleague's cell), `core` and `ran` (parts 3, 4, 6 and the bonus: a whole core
with a second SMF for the DNN of part 4, the data networks, two cells, the phones of part 4), `core5` and `ran5`
(part 5: a core with the first slice, two cells, one phone per slice). The phones the evaluation attaches run
`/usr/local/sbin/sre-5g-probe` on the `ran` machines.

States: `solve_part1` … `solve_part6` and `solve_bonus_suci` do one piece each (and fill its form); `final`
does everything ({total} points and {bonus} of bonus). Nothing needs a wait: an evaluation right after a state
gives the points.
""").format(total=94, bonus=6)),
        )

        # ---- part 1: the subscribers
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 — Subscribers"))
        sim1, sim2, sim3 = p1["plain"], p1["static"], p1["slice"]
        commands1 = "\n".join(part1_commands(d))
        self.question_dummy(
            section=self.section(0),
            title=tr("Subscribers: three new SIM cards, one stolen"),
            hash="8a44d0c1f2b7e935",
            description=tr("""
The operator **{mcc}/{mnc}** keeps its subscribers in the MongoDB database of **`db1`** (database `open5gs`,
already running). Its core and its cell are on machines you cannot open; they read this database each time a
phone registers. Work on `db1`, with `open5gs-dbctl` and `mongosh` (section @@ref:subscribers@@).

**1. Three new SIM cards.** Create their subscribers:

| SIM | IMSI | K | Operator key | Subscription |
|---|---|---|---|---|
| 1 | `{imsi1}` | `{k1}` | OPc `{opc1}` | DNN `{dnn_a}`, slice SST 1 without SD |
| 2 | `{imsi2}` | `{k2}` | OPc `{opc2}` | DNN `{dnn_a}`, slice SST 1 without SD; always the address `{static}`; at most {down} Mbit/s down and {up} Mbit/s up (AMBR) |
| 3 | `{imsi3}` | `{k3}` | **OP** `{op3}` | DNN `{dnn_b}`, slice SST 1 with SD `{sd}` |

The supplier of SIM 3 gave the operator's key **OP**, not an OPc.

**2. A stolen SIM.** The SIM `{stolen}` was reported stolen: it must no longer be able to register. The
subscribers that were already in the database must keep working.

**Testing.** The operator has test phones holding these SIM cards. From `db1`:

```bash
curl {bench}/          # the list of the phones
curl {bench}/sim1      # switches the phone of SIM 1 on, tells what it got, switches it off
curl {bench}/all
```

The phones are `sim1`, `sim2`, `sim3`, `stolen` and `other` (a subscriber who was there before you).
""").format(mcc=p1["mcc"], mnc=p1["mnc"], imsi1=sim1["imsi"], k1=sim1["k"], opc1=sim1["opc"],
            imsi2=sim2["imsi"], k2=sim2["k"], opc2=sim2["opc"], imsi3=sim3["imsi"], k3=sim3["k"], op3=sim3["op"],
            dnn_a=p1["dnn_a"], dnn_b=p1["dnn_b"], sd=p1["sd"], static=d.ip("static_1"), down=p1["down"],
            up=p1["up"], stolen=p1["stolen"]["imsi"], bench=bench)
            + hint(tr("""
**Hint 1.** Section @@ref:subscribers@@ lists the commands of `open5gs-dbctl` (`open5gs-dbctl help` too): one
creates a subscriber with a DNN, another with a DNN and a slice, and one command each sets a static address,
the rates, or removes a subscriber. No command takes an OP: that is what `mongosh` is for. Use the test phones
after each step.
"""))
            + hint(tr("""
**Hint 2.** What a test phone answers tells where it stops:

- `registration: refused (FIVEG_SERVICES_NOT_ALLOWED)`: no document has this IMSI (`open5gs-dbctl
  showfiltered`). It is the right answer for the stolen SIM once it is removed.
- `registration: refused (Authentication Reject)`, with `AUTN validation MAC mismatch`: the document is there,
  but K or the operator key differs from the SIM. For SIM 3: `security.op` must hold the OP **and**
  `security.opc` must be `null` (the command below shows both).
- `registration: accepted`, a session `not active` and `the phone says: MM status received with cause
  [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]`: the DNN or the slice of the document is not what the phone asks for
  (the line shows what it asked; `open5gs-dbctl showpretty` shows the document). SIM 3 created without its SD
  ends here.
- `registration: no answer`: the document has no slice the phone asks for at all (an SD given to SIM 1 or 2).
- a session with another address or other rates than asked: `static_ip` and `ambr_speed` were not run, or with
  the wrong unit (`2` is Mbit/s; the phone shows kbit/s).

The core reads the database at each registration: nothing to restart. The keys of SIM 3 as the database
holds them:

```bash
mongosh --quiet open5gs --eval 'db.subscribers.find({{imsi: "{imsi3}"}}, {{security: 1}})'
```
""").format(imsi3=sim3["imsi"]), level=2)
            + hint(tr("""
**Hint 3.** On `db1` (SIM 3 is first created with its OP in the place of the OPc, then corrected):

```bash
{commands}
```
""").format(commands=commands1), level=3)
            + instructor(tr("""
**Solution.** On `db1`:

```bash
{commands}
```

`add_ue_with_apn` and `add_ue_with_slice` write a whole document (one slice, one session); `static_ip` adds
`ue.ipv4` to that session and `ambr_speed` sets the rates (unit `2` = Mbit/s). The script has no command for an
OP: SIM 3 is created with the OP in the field `opc`, then `mongosh` moves it to `security.op` and sets
`security.opc` to `null`; computing the OPc from OP and K and storing it works as well. Check with
`curl {bench}/all`: `sim1`, `sim2` (address `{static}`, {down_k} and {up_k} kbit/s) and `sim3` (slice SD `{sd}`)
have a session, `stolen` is refused with `FIVEG_SERVICES_NOT_ALLOWED`, `other` still has its session.
""").format(commands=commands1, bench=bench, static=d.ip("static_1"), sd=p1["sd"],
            down_k=fiveg.ambr_kbps(p1["down"], "Mbps"), up_k=fiveg.ambr_kbps(p1["up"], "Mbps"))),
        )
        got1 = _session_in(phones1.get("sim1", {}), p1["dnn_a"], d.nets.pool_1a)
        got2 = _session_in(phones1.get("sim2", {}), p1["dnn_a"], d.nets.pool_1a)
        got3 = _session_in(phones1.get("sim3", {}), p1["dnn_b"], d.nets.pool_1b)
        other = _session_in(phones1.get("other", {}), p1["dnn_a"], d.nets.pool_1a)
        stolen_out = bool(phones1) and not phones1.get("stolen", {}).get("registered", True)
        ambr_ok = (got2.get("ambr_down") == fiveg.ambr_kbps(p1["down"], "Mbps")
                   and got2.get("ambr_up") == fiveg.ambr_kbps(p1["up"], "Mbps"))
        self.add_grade_element(title=no_tr("sim1_attached"), max_grade=3, grade_part=part1,
                               grade=3 * int(bool(got1)),
                               description=tr("SIM 1 registers and gets a session on its DNN"))
        self.add_grade_element(title=no_tr("sim2_static_address"), max_grade=2, grade_part=part1,
                               grade=2 * int(got2.get("address") == d.ip("static_1")),
                               description=tr("SIM 2 gets its static address"))
        self.add_grade_element(title=no_tr("sim2_ambr"), max_grade=2, grade_part=part1,
                               grade=2 * int(bool(got2) and ambr_ok),
                               description=tr("the session of SIM 2 has its maximum bit rates"))
        self.add_grade_element(title=no_tr("sim3_slice"), max_grade=4, grade_part=part1,
                               grade=4 * int(bool(got3) and got3.get("sd") == p1["sd"]),
                               description=tr("SIM 3 registers with its OP and gets a session in its slice"))
        self.add_grade_element(title=no_tr("stolen_refused"), max_grade=3, grade_part=part1,
                               grade=3 * int(stolen_out and bool(other)),
                               description=tr("the stolen SIM is refused, the earlier subscriber still served"))

        # ---- part 2: N2
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 — N2: an AMF and its cells"))
        amf2_lines = """```yaml
amf:
  ngap:
    server:
      - address: {amf}
  guami:
    - plmn_id:
        mcc: {mcc}
        mnc: {mnc}
  tai:
    - plmn_id:
        mcc: {mcc}
        mnc: {mnc}
      tac: [{tac}, {tac_b}]
  plmn_support:
    - plmn_id:
        mcc: {mcc}
        mnc: {mnc}
  amf_name: {name}
```
""".format(amf=d.ip("amf2"), mcc=p2["mcc"], mnc=p2["mnc"], tac=p2["tac"], tac_b=p2["tac_b"], name=p2["amf_name"])
        q2 = self.question_form(
            section=self.section(0),
            title=tr("N2: an AMF and its first cell"),
            hash="1f6b3c9e0d5a4782",
            description=tr("""
The operator **{mcc}/{mnc}** opens a new site. On **`amf2`** you run its AMF, on **`gnb2`** its first cell. A
second cell, run by a colleague on a machine you cannot open, is already configured and tries to reach your
AMF every few seconds.

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| N2 address of the AMF | `{amf}` (`amf2`, `eth0`) |
| Name of the AMF | `{name}` |
| Tracking area of your cell | `{tac}` |
| Tracking area of the colleague's cell | `{tac_b}` |
| Your cell | NCI `{nci}` with `idLength: 32`; its radio, N2 and N3 address is `{gnb}` (`gnb2`, `eth0`) |
| Slice | SST 1 without SD, as in the shipped files |

**1. The AMF** (`amf2`: `/etc/open5gs/amf.yaml`, unit `open5gs-amfd`). It listens for the gNBs on its N2
address, serves this PLMN and **both** tracking areas, and announces its name. Start it.

This AMF is alone: the rest of a core is not needed to accept a gNB. Its log repeats every ten seconds that it
cannot reach `127.0.0.200` (the SCP of a whole core): ignore these lines.

**2. Your cell** (`gnb2`: `/etc/ueransim/gnb.yaml`, unit `ueransim-gnb`): its PLMN, cell identity, tracking
area, its three addresses and the address of the AMF. Start it: its NG Setup must be accepted.

**3. The colleague's cell** needs nothing from you but an AMF that accepts it. Find its **gNB id**: it is in
the NG Setup Request it sends you.
""").format(mcc=p2["mcc"], mnc=p2["mnc"], amf=d.ip("amf2"), name=p2["amf_name"], tac=p2["tac"],
            tac_b=p2["tac_b"], nci=p2["nci"], gnb=d.ip("gnb2"))
            + hint(tr("""
**Hint 1.** Section @@ref:n2@@ shows both files with the keys to change, and section @@ref:tools@@ how to
start and question the two programs. In `amf.yaml` the PLMN is written three times (`guami`, `tai`,
`plmn_support`), and `tac` takes a list.
"""))
            + hint(tr("""
**Hint 2.** Check each side after its restart:

- `amf2`: `grep ngap_server /var/log/open5gs/amf.log` must show your N2 address, and `cat /proc/net/sctp/eps`
  a line with port `38412` and that address. `[127.0.0.5]:38412` means the file still has the shipped address.
- `gnb2`: `journalctl -u ueransim-gnb -n 20`. `NG Setup procedure is successful` is the goal.
  `SCTP could not connect: Connection refused`: nothing listens at the address of `amfConfigs` (the AMF is
  not started, or listens elsewhere). `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN`: the AMF
  does not serve this PLMN **or this tracking area** (it answers the same cause for both).
- The AMF's log says more than the cause it sends: `grep -A1 'NG-Setup failure' /var/log/open5gs/amf.log`
  gives `globalGNB_ID PLMN-ID is foreign` or `Cannot find Served TAI. Check 'amf.tai' configuration`.
- A gNB tries once: `systemctl restart ueransim-gnb` after each change, and after each restart of the AMF. To
  know whether it has its AMF, `nr-cli --dump` gives the name of the node, `nr-cli <name> -e amf-list` the id of
  its AMF and `-e 'amf-info <id>'` must say `state: CONNECTED` (`WAITING_NG_SETUP`: refused or not reached).
  `-e status` is not reliable for that: its `is-ngap-up` stays `true` when the AMF goes away.
- The colleague's cell: `curl -s http://127.0.0.5:9090/gnb-info` on `amf2` lists the gNBs the AMF accepted. If
  yours is there alone, the second tracking area is missing.
"""), level=2)
            + hint(tr("""
**Hint 3.** On `amf2`, in `/etc/open5gs/amf.yaml`, these keys (the others stay):

{amf_lines}
then `systemctl restart open5gs-amfd`. On `gnb2`, in `/etc/ueransim/gnb.yaml`:

```yaml
mcc: '{mcc}'
mnc: '{mnc}'
nci: '{nci}'
tac: {tac}
linkIp: {gnb}
ngapIp: {gnb}
gtpIp: {gnb}
amfConfigs:
  - address: {amf}
    port: 38412
```

then `systemctl restart ueransim-gnb`.
""").format(amf_lines=amf2_lines, mcc=p2["mcc"], mnc=p2["mnc"], nci=p2["nci"], tac=p2["tac"], gnb=d.ip("gnb2"),
            amf=d.ip("amf2")), level=3)
            + instructor(tr("""
**Solution.** On `amf2`, `/etc/open5gs/amf.yaml` (the shipped file with the N2 address, the PLMN in its three
places, the two tracking areas and the name):

```yaml
{amf_file}```

```bash
systemctl enable --now open5gs-amfd
```

On `gnb2`, `/etc/ueransim/gnb.yaml`:

```yaml
{gnb_file}```

```bash
systemctl enable --now ueransim-gnb
nr-cli {node} -e amf-list
```

The gNB's journal ends with `NG Setup procedure is successful`. With one tracking area only, the colleague's
cell is refused (`unknown-PLMN-or-SNPN`, the cause Open5GS gives for a tracking area it does not serve as
well). Its gNB id is **{gnb_id}** (`{gnb_hex}` in the capture; both forms are accepted): the value of
`gNB-ID` in its NG Setup Request (`tshark -i eth0 -f sctp -Y 'ngap.procedureCode == 21' -V` on `amf2`), or
`gnb_id` in `curl -s http://127.0.0.5:9090/gnb-info`.
""").format(amf_file=amf2_yaml(d), gnb_file=gnb2_yaml(d),
            node=fiveg.gnb_name(p2["mcc"], p2["mnc"], p2["nci"]), gnb_id=neighbour_id,
            gnb_hex=f"{neighbour_id:08x}"))
            + tr("""
**Question.**

- the gNB id of the colleague's cell, in decimal or in hexadecimal: @@{gnb_id:[0-9a-fA-FxX]+}@@
""")
            + hint(tr("""
**Hint 1.** The colleague's cell sends its identity each time it tries your AMF: capture N2 on `amf2` and
decode the NG Setup Request (section @@ref:n2@@; the field is `gNB-ID`), or ask the AMF which gNBs it accepted
(its page `gnb-info`, section @@ref:tools@@). Once accepted the cell sends no NG Setup any more: restart your
AMF while the capture runs, the cell comes back within ten seconds (and your own gNB needs a restart).
""")),
            cheat_answers={"final": {"gnb_id": str(neighbour_id)},
                           "solve_part2": {"gnb_id": str(neighbour_id)}},
        )
        amf2_address = fiveg.ngap_address(d.ip("amf2"))
        active2 = fiveg.parse_units(amf2.get("units"), [amf_unit])[amf_unit][0] == "active"
        listens2 = any(e["lport"] == fiveg.NGAP_PORT and d.ip("amf2") in e["local"]
                       for e in fiveg.parse_sctp(amf2.get("eps")))
        own2 = next(iter(fiveg.nodes(gnb2, "UERANSIM-gnb")), "")
        info2, amf_of_gnb2 = fiveg.node_answer(gnb2, own2, "info"), fiveg.gnb_amf(gnb2, own2)
        gnb2_up = amf_of_gnb2.get("address") == amf2_address
        gnb2_values = (_same_plmn(info2.get("plmn"), p2["mcc"], p2["mnc"])
                       and str(info2.get("tac")) == str(p2["tac"])
                       and str(info2.get("nci")) == str(int(p2["nci"], 16)))
        amf_of_cell2 = fiveg.gnb_amf(cell2, fiveg.gnb_name(p2["mcc"], p2["mnc"], p2["nci_b"]))
        cell2_up = amf_of_cell2.get("address") == amf2_address
        names2 = {amf_of_cell2.get("name"), amf_of_gnb2.get("name")} - {None}
        self.add_grade_element(title=no_tr("amf_n2"), max_grade=2, grade_part=part2,
                               grade=2 * int(active2 and listens2),
                               description=tr("the AMF runs and listens on its N2 address"))
        self.add_grade_element(title=no_tr("gnb2_ng_setup"), max_grade=4, grade_part=part2,
                               grade=4 * int(gnb2_up and gnb2_values),
                               description=tr("the gNB of gnb2, with its PLMN, cell identity and tracking area, "
                                              "has its NG Setup accepted"))
        self.add_grade_element(title=no_tr("neighbour_accepted"), max_grade=3, grade_part=part2,
                               grade=3 * int(cell2_up),
                               description=tr("the colleague's cell, in the second tracking area, is accepted too"))
        self.add_grade_element(title=no_tr("amf_name"), max_grade=2, grade_part=part2,
                               grade=2 * int(names2 == {p2["amf_name"]}),
                               description=tr("the AMF announces its name to its cells"))
        self.add_grade_element(title=no_tr("answer_gnb_id"), max_grade=3, grade_part=part2,
                               grade=3 * int(_same_number(q2.get("gnb_id", ""), neighbour_id)),
                               description=tr("gNB id of the colleague's cell"))

        # ---- part 3: registration, sessions, traffic
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 — Registration, sessions and traffic"))
        ue3_lines = """```yaml
supi: 'imsi-{imsi}'
mcc: '{mcc}'
mnc: '{mnc}'
key: '{k}'
op: '{opc}'
opType: 'OPC'
gnbSearchList:
  - {radio}
sessions:
  - type: 'IPv4'
    apn: '{dnn_a}'
    slice:
      sst: 1
  - type: 'IPv4'
    apn: '{dnn_b}'
    slice:
      sst: 1
```
""".format(imsi=p3["sim"]["imsi"], mcc=ref["mcc"], mnc=ref["mnc"], k=p3["sim"]["k"], opc=p3["sim"]["opc"],
            radio=d.ip("ran_radio"), dnn_a=p3["dnn_a"], dnn_b=p3["dnn_b"])
        q3 = self.question_form(
            section=self.section(0),
            title=tr("A phone, two PDU sessions"),
            hash="c7d92e4b6a0f1358",
            description=tr("""
You are a subscriber of the operator **{mcc}/{mnc}**, whose core and cell run on machines you cannot open. On
**`ue3`** you configure a phone (`/etc/ueransim/ue.yaml`, unit `ueransim-ue`).

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| IMSI | `{imsi}` |
| K | `{k}` |
| OPc | `{opc}` |
| Radio address of the cell | `{radio}` |
| Slice | SST 1 without SD |
| First data network | DNN `{dnn_a}`: the network `{net_a}`, a web server at `{dn_a}` |
| Second data network | DNN `{dnn_b}`: the network `{net_b}`, a web server at `{dn_b}` |

1. The phone **registers**.
2. It opens **two PDU sessions**, one per DNN.
3. Each data network is reached **through its own session**: add one route per network on `ue3`, so that
   `curl http://{dn_a}/` and `curl http://{dn_b}/` work without naming an interface. Each web server answers
   only the addresses of its own DNN.

Each web server answers a **code word** on its first line.
""").format(mcc=ref["mcc"], mnc=ref["mnc"], imsi=p3["sim"]["imsi"], k=p3["sim"]["k"], opc=p3["sim"]["opc"],
            radio=d.ip("ran_radio"), dnn_a=p3["dnn_a"], dnn_b=p3["dnn_b"], net_a=d.net("dn_3a"),
            net_b=d.net("dn_3b"), dn_a=d.ip("dn_3a"), dn_b=d.ip("dn_3b"))
            + hint(tr("""
**Hint 1.** Section @@ref:registration@@ shows the phone's file, the commands that tell where it stands
(`nr-cli`), what the interfaces `uesimtun0` and `uesimtun1` are, and how to send a network through one of
them. Each entry of `sessions` is one PDU session.
"""))
            + hint(tr("""
**Hint 2.**

- After `systemctl restart ueransim-ue`, `journalctl -u ueransim-ue -n 30` tells the story:
  `Initial Registration is successful`, then one `PDU Session establishment is successful` and one
  `TUN interface[uesimtunN, address] is up` per session.
- `AUTN validation MAC mismatch` then `Authentication Reject received`: K or OPc is mistyped, or `opType` does
  not say `'OPC'`. `No PLMN could be selected`: `mcc` / `mnc` are not those of the cell.
  `PLMN selection failure, no cells in coverage`: `gnbSearchList` is not the radio address of the cell.
- `MM status received with cause [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]` and a session that stays
  `PS-ACTIVE-PENDING` in `nr-cli imsi-{imsi} -e ps-list`: the `apn` of that session is mistyped.
- Which interface is which DNN: `ps-list` gives the address of each `apn`, `ip -br addr` the address of each
  `uesimtunN`. Do not rely on the order.
- The routes vanish with the interfaces at each restart of the phone: set them last.
""").format(imsi=p3["sim"]["imsi"]), level=2)
            + hint(tr("""
**Hint 3.** On `ue3`, in `/etc/ueransim/ue.yaml`, these keys (the others stay, `configured-nssai` and
`default-nssai` included):

{lines}
then `systemctl restart ueransim-ue`, and once both interfaces are up, with the interface that holds an address
of each pool (`{pool_a}` is `{dnn_a}`, `{pool_b}` is `{dnn_b}`):

```bash
ip -br addr show
ip route add {net_a} dev uesimtun0     # the interface whose address is in {pool_a}
ip route add {net_b} dev uesimtun1     # the interface whose address is in {pool_b}
```
""").format(lines=ue3_lines, dnn_a=p3["dnn_a"], dnn_b=p3["dnn_b"], net_a=d.net("dn_3a"), net_b=d.net("dn_3b"),
            pool_a=d.net("pool_3a"), pool_b=d.net("pool_3b")), level=3)
            + instructor(tr("""
**Solution.** On `ue3`, `/etc/ueransim/ue.yaml`:

```yaml
{ue_file}```

```bash
systemctl enable --now ueransim-ue
nr-cli imsi-{imsi} -e ps-list
ip -br addr show
```

The session of `{dnn_a}` has an address of `{pool_a}`, that of `{dnn_b}` an address of `{pool_b}`; usually
`uesimtun0` is the first entry of `sessions`, but the addresses decide. Then:

```bash
ip route add {net_a} dev uesimtun0     # the interface whose address is in {pool_a}
ip route add {net_b} dev uesimtun1     # the interface whose address is in {pool_b}
curl http://{dn_a}/
curl http://{dn_b}/
```

The code words are **{word_a}** and **{word_b}**. With the two routes exchanged, each server is silent: it
drops what does not come from its own pool.
""").format(ue_file=ue3_yaml(d), imsi=p3["sim"]["imsi"], dnn_a=p3["dnn_a"], dnn_b=p3["dnn_b"],
            pool_a=d.net("pool_3a"), pool_b=d.net("pool_3b"), net_a=d.net("dn_3a"), net_b=d.net("dn_3b"),
            dn_a=d.ip("dn_3a"), dn_b=d.ip("dn_3b"), word_a=p3["word_a"], word_b=p3["word_b"]))
            + tr("""
**Question.**

- the code word of the web server of the first data network: @@{word_a:[A-Za-z0-9-]+}@@
- the code word of the web server of the second data network: @@{word_b:[A-Za-z0-9-]+}@@
""")
            + hint(tr("""
**Hint 1.** Each word is the first line of what `curl` prints for the address of that web server, once the
phone has its session on that DNN. Without a route, `curl --interface uesimtunN` sends a request through one
session (section @@ref:registration@@).
""")),
            cheat_answers={"final": {"word_a": p3["word_a"], "word_b": p3["word_b"]},
                           "solve_part3": {"word_a": p3["word_a"], "word_b": p3["word_b"]}},
        )
        registered3 = fiveg.ue_registered(fiveg.node_answer(ue3, node3, "status"))
        sessions3 = fiveg.ue_sessions(fiveg.node_answer(ue3, node3, "ps-list")) if registered3 else []
        session3a, session3b = fiveg.session_of(sessions3, p3["dnn_a"]), fiveg.session_of(sessions3, p3["dnn_b"])
        in3a = bool(session3a) and fiveg.in_pool(session3a.get("address"), d.nets.pool_3a)
        in3b = bool(session3b) and fiveg.in_pool(session3b.get("address"), d.nets.pool_3b)
        self.add_grade_element(title=no_tr("ue3_registered"), max_grade=4, grade_part=part3,
                               grade=4 * int(registered3), description=tr("the phone of ue3 is registered"))
        self.add_grade_element(title=no_tr("ue3_session_a"), max_grade=3, grade_part=part3, grade=3 * int(in3a),
                               description=tr("PDU session on the first DNN, with an address of its pool"))
        self.add_grade_element(title=no_tr("ue3_session_b"), max_grade=3, grade_part=part3, grade=3 * int(in3b),
                               description=tr("PDU session on the second DNN, with an address of its pool"))
        self.add_grade_element(title=no_tr("ue3_route_a"), max_grade=2, grade_part=part3,
                               grade=2 * int(in3a and _first_line(word3a) == p3["word_a"]),
                               description=tr("the first data network is reached through its session"))
        self.add_grade_element(title=no_tr("ue3_route_b"), max_grade=2, grade_part=part3,
                               grade=2 * int(in3b and _first_line(word3b) == p3["word_b"]),
                               description=tr("the second data network is reached through its session"))
        self.add_grade_element(title=no_tr("answer_word_a"), max_grade=2, grade_part=part3,
                               grade=2 * int(q3.get("word_a", "").strip().lower() == p3["word_a"]),
                               description=tr("code word of the first data network"))
        self.add_grade_element(title=no_tr("answer_word_b"), max_grade=2, grade_part=part3,
                               grade=2 * int(q3.get("word_b", "").strip().lower() == p3["word_b"]),
                               description=tr("code word of the second data network"))

        # ---- part 4: the user plane
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 — The user plane"))
        nat4 = "\n".join(nat_commands(d))
        upf4_lines = """```yaml
upf:
  pfcp:
    server:
      - address: {n4}
  gtpu:
    server:
      - address: {n3}
  session:
    - subnet: {pool}
      gateway: {gw}
      dnn: {dnn}
```
""".format(n4=d.ip("upf4_n4_4"), n3=d.ip("upf4_n3_4"), pool=d.net("pool_4"), gw=d.gw("pool_4"), dnn=p4["dnn"])
        q4 = self.question_form(
            section=self.section(0),
            title=tr("A UPF between N4, N3 and N6"),
            hash="3e80a5d17c4f9b26",
            description=tr("""
The operator **{mcc}/{mnc}** (machines you cannot open) asks you to run the UPF of its data network
`{dnn}` on **`upf4`**. Its SMF for this DNN already names your UPF and calls it every ten seconds or so; a cell
is ready on the N3 network; the data network is behind your third interface.

| | Interface of `upf4` | Your address | The other side |
|---|---|---|---|
| **N4** | `eth0` | `{n4}` | the SMF of this DNN, `{smf}` |
| **N3** | `eth1` | `{n3}` | a cell of the operator |
| **N6** | `eth2` | `{n6}` | the data network: a web server at `{dn}` |

Pool of the DNN `{dnn}`: `{pool}`, gateway `{gw}`.

1. **The UPF** (`/etc/open5gs/upf.yaml`, unit `open5gs-upfd`): PFCP on its N4 address, GTP-U on its N3
   address, the pool with its DNN.
2. **`ogstun`** carries the gateway address of the pool (`/etc/systemd/network/99-open5gs.network`).
3. **Routing**: `upf4` forwards between `ogstun` and N6 (it does not at start), and since the data network has
   no route to the pool, it hides the phones behind its own N6 address (source NAT, in an nftables table of
   your own).

**Testing.** The operator has a test phone in this DNN. From `upf4`:

```bash
curl {bench}/phone4      # switches the phone on, tells what it got and what the web server answered
```

**A phone that talks.** Another phone of the operator stays switched on in this DNN. Every few seconds it
sends a request that carries a **code word** to the web server, and about once a minute it attaches again.
Once your UPF works, look at this phone in captures of N4 and N3 (section @@ref:user-plane@@). The test phone
sends no code word.
""").format(mcc=ref["mcc"], mnc=ref["mnc"], dnn=p4["dnn"], n4=d.ip("upf4_n4_4"), n3=d.ip("upf4_n3_4"),
            n6=d.ip("upf4_n6_4"), smf=d.ip("core_n4_4"), dn=d.ip("core_n6_4"), pool=d.net("pool_4"),
            gw=d.gw("pool_4"), bench=bench_url(d, "bench_4"))
            + hint(tr("""
**Hint 1.** Section @@ref:user-plane@@ has the three steps in order: the file of the UPF, the file of
`ogstun` with `systemd-networkd`, then forwarding and NAT, with the commands that show each side.
"""))
            + hint(tr("""
**Hint 2.**

- `ss -lun` must show `{n4}:8805` and `{n3}:2152`. With `127.0.0.7` there, the SMF calls and nobody answers:
  `tshark -i eth0 -f 'udp port 8805'` shows its `PFCP Association Setup Request` alone.
- `grep associated /var/log/open5gs/upf.log`: `PFCP associated [{smf}]:8805` once the SMF's next call is
  answered (ten seconds or so).
- `ip -br addr show ogstun` must show `{gw}` once the UPF runs (before, the interface is `DOWN` without
  address). The shipped file gives it `10.45.0.1/16`.
- The test phone says `PDU Session Establishment Reject received [NETWORK_FAILURE]`: the SMF has no UPF yet
  (no association on N4).
- The phone has its session (`grep IPv4 /var/log/open5gs/upf.log`) but the web server never answers: look at
  N6 with `tshark -i eth2`. Nothing leaves: forwarding is off (`sysctl net.ipv4.ip_forward`). Requests leave
  with a source in `{pool}` and get no answer: the NAT is missing. When all is right the test phone shows
  what the web server saw: `client {n6}`.
- The machine may already have a table `ip nat` that the system manages (`nft list tables`): leave it and
  make a table of your own.
""").format(n4=d.ip("upf4_n4_4"), n3=d.ip("upf4_n3_4"), smf=d.ip("core_n4_4"), gw=d.gw("pool_4"),
            pool=d.net("pool_4"), n6=d.ip("upf4_n6_4")), level=2)
            + hint(tr("""
**Hint 3.** On `upf4`, in `/etc/open5gs/upf.yaml`, these keys (the IPv6 entry of `session` goes away):

{lines}
In `/etc/systemd/network/99-open5gs.network`, one `Address=` line in `[Network]`, in place of the two shipped
ones:

```ini
Address={gw}/{prefix}
```

then:

```bash
systemctl restart systemd-networkd
systemctl restart open5gs-upfd
sysctl -w net.ipv4.ip_forward=1
{nat}
```
""").format(lines=upf4_lines, gw=d.gw("pool_4"), prefix=d.nets.pool_4.prefixlen, nat=nat4), level=3)
            + instructor(tr("""
**Solution.** On `upf4`, `/etc/open5gs/upf.yaml`:

```yaml
{upf_file}```

`/etc/systemd/network/99-open5gs.network`:

```ini
{network_file}```

```bash
systemctl restart systemd-networkd
systemctl enable --now open5gs-upfd
sysctl -w net.ipv4.ip_forward=1
{nat}
```

Within ten seconds the log of the UPF says `PFCP associated [{smf}]:8805`; `curl {bench}/phone4` then shows
an active session and `client {n6}`, the address the web server saw.

The answers: the phone that talks has the address **{phone}** (a static address of its subscription: the field
*UE IP Address* of the PFCP Session Establishment Request,
`tshark -i eth0 -f 'udp port 8805' -Y 'pfcp.msg_type == 50' -T fields -e pfcp.ue_ip_addr_ipv4`, the inner
source of its packets on N3, or the line `UE F-SEID … IPv4[…]` of the UPF's log; the test phone, which also
shows there at each evaluation, has another address); its gNB is at **{gnb}** on N3
(the outer source of its GTP-U packets, or *Outer Header Creation* in the Session Modification Request); the
code word is **{word}** (`tshark -i eth1 -f 'udp port 2152' -Y http.request -T fields -e ip.src -e
http.request.uri`, or the same request on N6 after the NAT).
""").format(upf_file=upf4_yaml(d), network_file=tun_network(d, "pool_4"), nat=nat4, smf=d.ip("core_n4_4"),
            phone=d.ip("beacon_4"), gnb=d.ip("ran_n3_4"), word=p4["word"], bench=bench_url(d, "bench_4"),
            n6=d.ip("upf4_n6_4")))
            + tr("""
**Question.** About the phone that sends the code word:

- the address the SMF gave it: @@{phone:[0-9.]+}@@
- the N3 address of the gNB that carries it: @@{gnb:[0-9.]+}@@
- the code word it sends: @@{word:[A-Za-z0-9-]+}@@
""")
            + hint(tr("""
**Hint 1.** The three values travel through `upf4` once the phone that talks has its session. Its address is
what the SMF tells the UPF in the *PFCP Session Establishment Request* on N4 (sent when a phone attaches: wait
for the next time, and mind the test phone, which attaches at each evaluation), and the inner source of its
packets on N3. The gNB is the outer source of those packets. The
code word is in the address the phone asks the web server for. Section @@ref:user-plane@@ has the `tshark`
commands and how a field that exists twice is printed.
""")),
            cheat_answers={
                "final": {"phone": d.ip("beacon_4"), "gnb": d.ip("ran_n3_4"), "word": p4["word"]},
                "solve_part4": {"phone": d.ip("beacon_4"), "gnb": d.ip("ran_n3_4"), "word": p4["word"]}},
        )

        def upf_ready(sections: dict, pfcp: str, gtpu: str, pool: str) -> bool:
            listeners = fiveg.parse_udp_listeners(sections.get("udp"))
            tun = fiveg.interface_addresses(sections.get("tun")).get(fiveg.TUN_DEVICE, [])
            return ((pfcp, fiveg.PFCP_PORT, "open5gs-upfd") in listeners
                    and (gtpu, fiveg.GTPU_PORT, "open5gs-upfd") in listeners
                    and any(str(i.ip) == d.gw(pool) for i in tun)
                    and fiveg.parse_units(sections.get("units"), [upf_unit])[upf_unit][0] == "active")

        phone4 = phones4.get("phone4", {})
        session4 = _session_in(phone4, p4["dnn"], d.nets.pool_4)
        check4 = next(iter(phone4.get("checks") or []), {})
        nat_ok = bool(session4) and f"client {d.ip('upf4_n6_4')}" in str(
            check4.get("output"))
        self.add_grade_element(title=no_tr("upf4_ready"), max_grade=3, grade_part=part4,
                               grade=3 * int(upf_ready(upf4, d.ip("upf4_n4_4"), d.ip("upf4_n3_4"), "pool_4")),
                               description=tr("the UPF runs with PFCP on its N4 address, GTP-U on its N3 address "
                                              "and the gateway of the pool on ogstun"))
        self.add_grade_element(title=no_tr("upf4_session"), max_grade=4, grade_part=part4,
                               grade=4 * int(bool(session4)),
                               description=tr("a phone of the operator gets a session through this UPF"))
        self.add_grade_element(title=no_tr("upf4_nat"), max_grade=3, grade_part=part4, grade=3 * int(nat_ok),
                               description=tr("the phone reaches the data network, which sees the N6 address of "
                                              "the UPF"))
        self.add_grade_element(title=no_tr("answer_phone"), max_grade=2, grade_part=part4,
                               grade=2 * int(q4.get("phone", "").strip() == d.ip("beacon_4")),
                               description=tr("address of the phone"))
        self.add_grade_element(title=no_tr("answer_gnb"), max_grade=2, grade_part=part4,
                               grade=2 * int(q4.get("gnb", "").strip() == d.ip("ran_n3_4")),
                               description=tr("N3 address of the gNB"))
        self.add_grade_element(title=no_tr("answer_word"), max_grade=2, grade_part=part4,
                               grade=2 * int(q4.get("word", "").strip().lower() == p4["word"]),
                               description=tr("code word sent by the phone"))

        # ---- part 5: a second slice
        part5 = self.add_grade_part(no_tr("part5"), tr("Part 5 — A second slice"))
        upf5_lines = """```yaml
upf:
  pfcp:
    server:
      - address: {n4}
  gtpu:
    server:
      - address: {n3}
  session:
    - subnet: {pool}
      gateway: {gw}
      dnn: {dnn}
```
""".format(n4=d.ip("upf5_n4_5"), n3=d.ip("upf5_n3_5"), pool=d.net("pool_5b"), gw=d.gw("pool_5b"),
            dnn=p5["dnn_b"])
        smf5_lines = """```yaml
smf:
  sbi:
    server:
      - address: {sbi}
        port: 7777
    client:
      scp:
        - uri: http://{scp}:7777
  pfcp:
    server:
      - address: {n4}
    client:
      upf:
        - address: {upf}
  session:
    - subnet: {pool}
      gateway: {gw}
      dnn: {dnn}
  info:
    - s_nssai:
        - sst: 1
          sd: {sd}
          dnn:
            - {dnn}
```
""".format(sbi=d.ip("smf5_sbi_5"), scp=d.ip("core5_sbi_5"), n4=d.ip("smf5_n4_5"), upf=d.ip("upf5_n4_5"),
            pool=d.net("pool_5b"), gw=d.gw("pool_5b"), dnn=p5["dnn_b"], sd=p5["sd_b"])
        self.question_dummy(
            section=self.section(0),
            title=tr("A second slice with its own SMF and UPF"),
            hash="b0f3672d9e1c5a48",
            description=tr("""
The operator **{mcc}/{mnc}** has one slice, served by the SMF and the UPF of its core (machines you cannot
open). It adds a second slice for a customer, with an SMF and a UPF of its own: yours, on **`smf5`** and
**`upf5`**. The AMF, the NSSF, the cells and the subscribers already know the new slice; its phones register,
ask for a session and get none, because no SMF takes it.

| | |
|---|---|
| The existing slice | SST 1, SD `{sd_a}`, DNN `{dnn_a}` |
| **The new slice** | SST 1, SD `{sd_b}`, DNN `{dnn_b}` |
| Pool of the new DNN | `{pool}`, gateway `{gw}` |
| The SCP of the operator | `http://{scp}:7777` |

| Machine | Interface | Address | For |
|---|---|---|---|
| `smf5` | `eth0` | `{sbi}` | SBI: where the core reaches your SMF |
| `smf5` | `eth1` | `{smf_n4}` | N4 |
| `upf5` | `eth0` | `{upf_n4}` | N4 |
| `upf5` | `eth1` | `{upf_n3}` | N3: a cell of the operator is on this network |

1. **The UPF** (`upf5`: `/etc/open5gs/upf.yaml`, unit `open5gs-upfd`): PFCP on its N4 address, GTP-U on its N3
   address, the pool with its DNN, and `ogstun` with the gateway of the pool.
2. **The SMF** (`smf5`: `/etc/open5gs/smf.yaml`, unit `open5gs-smfd`): its SBI server on its SBI address, the
   operator's SCP as its client, PFCP on its N4 address with `upf5` as its UPF, the pool with its DNN, and an
   `info` section that says it takes **this slice and this DNN, nothing else**.

The phones of the existing slice must stay with the operator's own SMF: an SMF that registers without saying
what it takes is a candidate for every session.

**Testing.** The operator has one test phone in each slice. From `upf5`:

```bash
curl {bench}/slice_b     # the phone of the new slice: its session, a ping of the gateway of its pool
curl {bench}/slice_a     # the phone of the existing slice
curl {bench}/all
```
""").format(mcc=p5["mcc"], mnc=p5["mnc"], sd_a=p5["sd_a"], dnn_a=p5["dnn_a"], sd_b=p5["sd_b"], dnn_b=p5["dnn_b"],
            pool=d.net("pool_5b"), gw=d.gw("pool_5b"), scp=d.ip("core5_sbi_5"), sbi=d.ip("smf5_sbi_5"),
            smf_n4=d.ip("smf5_n4_5"), upf_n4=d.ip("upf5_n4_5"), upf_n3=d.ip("upf5_n3_5"),
            bench=bench_url(d, "ran5_n3_5"))
            + hint(tr("""
**Hint 1.** Section @@ref:slices@@ shows the file of an SMF on a machine of its own, key by key, and what its
`info` section does; section @@ref:user-plane@@ has the file of the UPF and `ogstun`. Start with the UPF: the
SMF needs it.
"""))
            + hint(tr("""
**Hint 2.**

- `upf5`: `ss -lun` shows `{upf_n4}:8805` and `{upf_n3}:2152`, and once the UPF runs `ip -br addr show ogstun`
  shows `{gw}`.
- `smf5`, in `/var/log/open5gs/smf.log` after a restart: `pfcp_server() [{smf_n4}]:8805`,
  `nghttp2_server() [http://{sbi}]:7777` and `NF registered`. Lines that repeat
  `Failed to connect to 127.0.0.200`: the `scp` client still has the shipped address.
  `Retry association with peer failed [127.0.0.7]:8805`: `pfcp.client.upf` still names the shipped UPF.
- On `upf5`, `grep associated /var/log/open5gs/upf.log` gives `PFCP associated [{smf_n4}]:8805` when the two
  agree on N4.
- What the test phone of the new slice says tells where its request went.
  `SM forwarding failure … cause[PAYLOAD_NOT_FORWARDED]`: no SMF takes this slice and DNN (yours is not
  registered, or its `info` names another slice or DNN).
  `PDU Session Establishment Reject received [INSUFFICIENT_RESOURCES_FOR_SPECIFIC_SLICE_AND_DNN]`: your SMF
  registered the address `127.0.0.4` (its `sbi.server` was left as shipped), which on the core is the
  operator's own SMF: the request went there. `… Reject received [NETWORK_FAILURE]`: your SMF got the request
  and has no UPF.
- Each session your SMF creates leaves a line `UE SUPI[…] DNN[…] IPv4[…]` in its log. One with the DNN
  `{dnn_a}`: your SMF takes the other slice, its `info` is missing or too wide.
- In the Open5GS files an SD is six hexadecimal digits without quotes and without `0x`: `sd: {sd_b}`.
""").format(upf_n4=d.ip("upf5_n4_5"), upf_n3=d.ip("upf5_n3_5"), gw=d.gw("pool_5b"), smf_n4=d.ip("smf5_n4_5"),
            sbi=d.ip("smf5_sbi_5"), dnn_a=p5["dnn_a"], sd_b=p5["sd_b"]), level=2)
            + hint(tr("""
**Hint 3.** On `upf5`, in `/etc/open5gs/upf.yaml`, these keys (the IPv6 entry of `session` goes away):

{upf_lines}
in `/etc/systemd/network/99-open5gs.network` the line `Address={gw}/{prefix}` in place of the two shipped
`Address=` lines, then `systemctl restart systemd-networkd` and `systemctl restart open5gs-upfd`.

On `smf5`, in `/etc/open5gs/smf.yaml`, these keys (the IPv6 entry of `session` goes away; `gtpc`, `gtpu`,
`metrics`, `dns`, `mtu` stay):

{smf_lines}
then `systemctl restart open5gs-smfd`.
""").format(upf_lines=upf5_lines, smf_lines=smf5_lines, gw=d.gw("pool_5b"), prefix=d.nets.pool_5b.prefixlen),
                 level=3)
            + instructor(tr("""
**Solution.** On `upf5`, `/etc/open5gs/upf.yaml`:

```yaml
{upf_file}```

`/etc/systemd/network/99-open5gs.network`:

```ini
{network_file}```

```bash
systemctl restart systemd-networkd
systemctl enable --now open5gs-upfd
```

On `smf5`, `/etc/open5gs/smf.yaml` (no `freeDiameter` line: it is for 4G; leaving the shipped one is harmless):

```yaml
{smf_file}```

```bash
systemctl enable --now open5gs-smfd
grep -e registered -e associated /var/log/open5gs/smf.log
```

The SMF registers in the NRF through the SCP with `{sbi}` and its `info`; the AMF then finds it for the slice
SD `{sd_b}` and the DNN `{dnn_b}` only (`curl {bench}/all`: both phones have a session, each in its own pool).
Without `info` its profile names no slice (`smfInfo` is absent): the first line of the evaluation of this part
stays at 0, because such an SMF is a candidate for the sessions of the slice SD `{sd_a}` too. In the runs made
when this lab was written the operator's SMF kept its own phones all the same; nothing guarantees it, and the
last line of the evaluation checks that they still get an address of the operator's pool.
""").format(upf_file=upf5_yaml(d), network_file=tun_network(d, "pool_5b"), smf_file=smf5_yaml(d),
            sbi=d.ip("smf5_sbi_5"), sd_a=p5["sd_a"], sd_b=p5["sd_b"], dnn_b=p5["dnn_b"],
            bench=bench_url(d, "ran5_n3_5"))),
        )
        profile5 = next((p for p in fiveg.nrf_profiles(nrf5)
                         if d.ip("smf5_sbi_5") in fiveg.profile_addresses(p)
                         and p.get("nfStatus") == "REGISTERED"), None)
        info5 = fiveg.profile_smf_info(profile5) if profile5 else None
        slice_b = _session_in(phones5.get("slice_b", {}), p5["dnn_b"], d.nets.pool_5b)
        slice_a = _session_in(phones5.get("slice_a", {}), p5["dnn_a"], d.nets.pool_5a)
        ping5 = bool(next(iter(phones5.get("slice_b", {}).get("checks") or []), {}).get("ok"))
        self.add_grade_element(title=no_tr("smf5_registered"), max_grade=4, grade_part=part5,
                               grade=4 * int(info5 == [(1, p5["sd_b"], (p5["dnn_b"],))]),
                               description=tr("the SMF is registered in the NRF for its slice and its DNN, and "
                                              "for nothing else"))
        self.add_grade_element(title=no_tr("upf5_ready"), max_grade=3, grade_part=part5,
                               grade=3 * int(upf_ready(upf5, d.ip("upf5_n4_5"), d.ip("upf5_n3_5"), "pool_5b")),
                               description=tr("the UPF runs with PFCP on its N4 address, GTP-U on its N3 address "
                                              "and the gateway of the pool on ogstun"))
        self.add_grade_element(title=no_tr("slice_b_session"), max_grade=4, grade_part=part5,
                               grade=4 * int(bool(slice_b)),
                               description=tr("a phone of the new slice gets a session from this SMF"))
        self.add_grade_element(title=no_tr("slice_b_traffic"), max_grade=2, grade_part=part5,
                               grade=2 * int(bool(slice_b) and ping5),
                               description=tr("its packets go through this UPF"))
        self.add_grade_element(title=no_tr("slice_a_kept"), max_grade=3, grade_part=part5,
                               grade=3 * int(bool(slice_b) and bool(slice_a)),
                               description=tr("a phone of the existing slice is still served by the operator's "
                                              "own SMF"))

        # ---- part 6: troubleshooting
        part6 = self.add_grade_part(no_tr("part6"), tr("Part 6 — Troubleshooting"))
        faults = fault_texts(d)
        self.question_dummy(
            section=self.section(0),
            title=tr("Troubleshooting: a cell and a phone that do not work"),
            hash="62d1b8e4f09a7c35",
            description=tr("""
The operator **{mcc}/{mnc}** (its core is on machines you cannot open) had a cell and a phone installed by a
contractor, on **`gnb6`** and **`ue6`**. Both are configured and started, and the phone has no service. There
are **three faults** in `/etc/ueransim/gnb.yaml` of `gnb6` and `/etc/ueransim/ue.yaml` of `ue6`. Here is what
the operator ordered:

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| N2 address of the AMF | `{amf}` |
| Tracking area of the cell | `{tac}` |
| Slice | SST 1, SD `{sd}` |
| DNN | `{dnn}`; pool `{pool}`, gateway `{gw}` |
| `gnb6` | NCI `{nci}`; radio address `{radio}` (`eth1`); N2 and N3 address `{n2}` (`eth0`) |
| N3 address of the operator's UPF | `{upf}`; `gnb6` already has its route to it |
| The SIM of `ue6` | IMSI `{imsi}`, K `{k}`, **OP** `{op}` (an OP, not an OPc) |

Find and repair the three faults, stage by stage (section @@ref:troubleshooting@@): the cell accepted by the
AMF, the phone registered, its session active with an address of the pool, and
`ping -I uesimtun0 {gw}` answered from `ue6`.
""").format(mcc=ref["mcc"], mnc=ref["mnc"], amf=d.ip("core_n2_6"), tac=p6["tac"], sd=p6["sd"], dnn=p6["dnn"],
            pool=d.net("pool_6"), gw=d.gw("pool_6"), nci=p6["nci"], radio=d.ip("gnb6_radio_6"),
            n2=d.ip("gnb6_n2_6"), upf=d.ip("core_bh"), imsi=p6["sim"]["imsi"], k=p6["sim"]["k"],
            op=p6["sim"]["op"])
            + hint(tr("""
**Hint 1.** Section @@ref:troubleshooting@@ gives the four stages, the command that checks each and where its
cause shows. Go in that order and repair one fault at a time: a later stage cannot work before the earlier
ones. `nr-cli --dump` gives the names of the nodes on each machine.
"""))
            + hint(tr("""
**Hint 2.** What each fault looks like:

- **The cell.** `journalctl -u ueransim-gnb -n 20` on `gnb6`.
  `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN`: the AMF does not serve the PLMN **or the
  tracking area** the cell announces: compare `nr-cli <gnb> -e info` with the table. The journal stops at
  `Trying to establish SCTP connection... (address:38412)` and `nr-cli` answers `unable process command`: the
  cell waits for an AMF that is not at that address.
- **The phone.** `journalctl -u ueransim-ue -n 30` on `ue6`. `No PLMN could be selected` and
  `LIMITED-SERVICE`: the phone looks for another PLMN than the cell's. `AUTN validation MAC mismatch` then
  `Authentication Reject received`: its K is wrong, or `opType` says the wrong kind of key.
- **The session.** `MM status received with cause [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]`, and
  `nr-cli <ue> -e ps-list` shows `PS-ACTIVE-PENDING` without address: the `apn` or the `slice` of the session is
  not what the subscription has. The slice it shows is the one the phone asked for.
- **The packets.** Session `PS-ACTIVE`, an address of the pool, and `ping -I uesimtun0` loses everything: the
  tunnel has a wrong end. `nr-cli <gnb> -e info` shows `gtp-ip`, the address the cell gives the UPF for its
  tunnels: it must be its N3 address.

Restart `ueransim-gnb` after a change on `gnb6`, then `ueransim-ue` on `ue6` to make the phone try again at
once (a phone that was refused does not try again by itself).
"""), level=2)
            + hint(tr("""
**Hint 3.** The lines that may be wrong, as they must be. On `gnb6`, `/etc/ueransim/gnb.yaml`:

```yaml
mcc: '{mcc}'
mnc: '{mnc}'
tac: {tac}
gtpIp: {n2}
amfConfigs:
  - address: {amf}
```

On `ue6`, `/etc/ueransim/ue.yaml`:

```yaml
mcc: '{mcc}'
mnc: '{mnc}'
key: '{k}'
op: '{op}'
opType: 'OP'
sessions:
  - type: 'IPv4'
    apn: '{dnn}'
    slice:
      sst: 1
      sd: 0x{sd}
```

then `systemctl restart ueransim-gnb` on `gnb6`, and `systemctl restart ueransim-ue` on `ue6`.
""").format(mcc=ref["mcc"], mnc=ref["mnc"], tac=p6["tac"], n2=d.ip("gnb6_n2_6"), amf=d.ip("core_n2_6"),
            k=p6["sim"]["k"], op=p6["sim"]["op"], dnn=p6["dnn"], sd=p6["sd"]), level=3)
            + instructor(_by_language(tr("""
**Solution.** The three faults of this project (one per family: the NG Setup, the registration, the session
or its packets):

{repairs}

```bash
systemctl restart ueransim-gnb     # on gnb6, after its change(s)
nr-cli {gnb} -e amf-list           # then 'amf-info <id>': state: CONNECTED
systemctl restart ueransim-ue      # on ue6
nr-cli {ue} -e ps-list
ping -c 2 -I uesimtun0 {gw}
```

The messages are those of section @@ref:troubleshooting@@: `unknown-PLMN-or-SNPN` for a wrong MNC or tracking
area of the cell, a journal that stops at `Trying to establish SCTP connection` for a wrong AMF address,
`No PLMN could be selected` for a wrong MNC of the phone, `AUTN validation MAC mismatch` for a wrong K or an OP
declared as OPc, `DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED` for a wrong DNN or SD of the session, and an active
session without traffic for a `gtpIp` that is the radio address of the cell (the UPF has no route to it).
"""), repairs={lang: "\n".join(f"- `{faults[f][0]}`{colon} `{faults[f][1]}` → `{faults[f][2]}`"
                                   for f in p6["faults"])
                   for lang, colon in (("en", ":"), ("fr", " :"))},
            gnb=fiveg.gnb_name(ref["mcc"], ref["mnc"], p6["nci"]), ue=node6, gw=d.gw("pool_6"))),
        )
        ng6 = any(fiveg.gnb_amf(gnb6, node).get("address") == fiveg.ngap_address(d.ip("core_n2_6"))
                  for node in fiveg.nodes(gnb6, "UERANSIM-gnb"))
        registered6 = ng6 and fiveg.ue_registered(fiveg.node_answer(ue6, node6, "status"))
        session6 = fiveg.session_of(fiveg.ue_sessions(fiveg.node_answer(ue6, node6, "ps-list")), p6["dnn"])
        in6 = registered6 and bool(session6) and fiveg.in_pool(session6.get("address"), d.nets.pool_6)
        self.add_grade_element(title=no_tr("gnb6_ng_setup"), max_grade=4, grade_part=part6, grade=4 * int(ng6),
                               description=tr("the NG Setup of the cell is accepted"))
        self.add_grade_element(title=no_tr("ue6_registered"), max_grade=4, grade_part=part6,
                               grade=4 * int(registered6), description=tr("the phone is registered"))
        self.add_grade_element(title=no_tr("ue6_session"), max_grade=4, grade_part=part6, grade=4 * int(in6),
                               description=tr("its PDU session is active, with an address of the pool"))
        self.add_grade_element(title=no_tr("ue6_traffic"), max_grade=4, grade_part=part6,
                               grade=4 * int(in6 and ping6 == 0),
                               description=tr("packets go through the session"))

        # ---- bonus: the concealed identity
        bonus = self.add_grade_part(no_tr("bonus_suci"), tr("Bonus — A concealed identity"))
        ue7_lines = """```yaml
supi: 'imsi-{imsi}'
mcc: '{mcc}'
mnc: '{mnc}'
protectionScheme: 1
homeNetworkPublicKey: '{public}'
homeNetworkPublicKeyId: {key_id}
key: '{k}'
op: '{opc}'
opType: 'OPC'
gnbSearchList:
  - {radio}
sessions:
  - type: 'IPv4'
    apn: '{dnn}'
    slice:
      sst: 1
```
""".format(imsi=p7["sim"]["imsi"], mcc=ref["mcc"], mnc=ref["mnc"], public=p7["public"], key_id=p7["key_id"],
            k=p7["sim"]["k"], opc=p7["sim"]["opc"], radio=d.ip("ran_radio"), dnn=p7["dnn"])
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: a phone that hides its identity"),
            hash="e95a2c70d3b6184f",
            description=tr("""
On **`ue7`**, configure a second phone of the operator **{mcc}/{mnc}** (the operator and the cell of part 3,
which you need not have done) that **never sends its identity in clear**: it conceals it with the protection
scheme **profile A** and the operator's home network key (section @@ref:suci@@).

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| IMSI | `{imsi}` |
| K | `{k}` |
| OPc | `{opc}` |
| Radio address of the cell | `{radio}` |
| DNN | `{dnn}`, slice SST 1 without SD |
| Home network public key (profile A) | `{public}` |
| Identifier of this key | `{key_id}` |

The phone must be registered, and the operator must have received a concealed identity made with this key: its
AMF keeps the SUCI of each phone, and the evaluation reads it there.
""").format(mcc=ref["mcc"], mnc=ref["mnc"], imsi=p7["sim"]["imsi"], k=p7["sim"]["k"], opc=p7["sim"]["opc"],
            radio=d.ip("ran_radio"), dnn=p7["dnn"], public=p7["public"], key_id=p7["key_id"])
            + hint(tr("""
**Hint 1.** Section @@ref:suci@@ explains the three keys of the phone's file that decide what its SUCI is, and
section @@ref:registration@@ the rest of the file. A phone left with the null scheme registers too, with its
subscriber number readable in its SUCI: that is not what is asked.
"""))
            + hint(tr("""
**Hint 2.**

- The public key and its identifier go together: the operator's UDM finds its private key by the identifier.
  With another identifier, or with the key of the sample file, the phone is refused:
  `Initial Registration failed [FIVEG_SERVICES_NOT_ALLOWED]` in `journalctl -u ueransim-ue -n 20` on `ue7`.
- To see what the phone sends, capture its radio link while it starts:
  `tshark -i eth0 -f 'udp port 4997' -Y nas-5gs -V | grep -A7 'Type of identity: SUCI'`, then
  `systemctl restart ueransim-ue` in another terminal. With profile A the line `Protection scheme Id` says
  `ECIES scheme profile A (1)` and a `Scheme output` replaces the `MSIN` line.
- After a successful registration `nr-cli imsi-{imsi} -e status` shows `stored-suci: no-identity`: the phone
  now uses the temporary identity the AMF gave it. It is no proof of anything.
""").format(imsi=p7["sim"]["imsi"]), level=2)
            + hint(tr("""
**Hint 3.** On `ue7`, in `/etc/ueransim/ue.yaml`, these keys (the others stay):

{lines}
then `systemctl restart ueransim-ue`.
""").format(lines=ue7_lines), level=3)
            + instructor(tr("""
**Solution.** On `ue7`, `/etc/ueransim/ue.yaml`:

```yaml
{ue_file}```

```bash
systemctl enable --now ueransim-ue
nr-cli imsi-{imsi} -e status
```

The operator's AMF then records `suci-0-{mcc}-{mnc}-0000-1-{key_id}-…`: scheme 1 (profile A), key {key_id},
and a scheme output in place of the subscriber number. The private key of this instance is on the hidden core
only (`{hnet}`); the keys the Open5GS package ships are not used.
""").format(ue_file=ue7_yaml(d), imsi=p7["sim"]["imsi"], mcc=ref["mcc"], mnc=ref["mnc"], key_id=p7["key_id"],
            hnet=hnet_path(d))),
        )
        registered7 = fiveg.ue_registered(fiveg.node_answer(ue7, node7, "status"))
        suci7 = fiveg.parse_suci(next((u.get("suci") for u in seen if u.get("supi") == node7), None)) or {}
        concealed7 = suci7.get("scheme") == 1 and suci7.get("key_id") == p7["key_id"]
        self.add_grade_element(title=no_tr("ue7_concealed"), max_grade=6, grade_part=bonus, bonus=True,
                               grade=6 * int(registered7 and concealed7),
                               description=tr("the phone is registered and the operator received its identity "
                                              "concealed with profile A and the right key"))


_TRANSLATIONS = {'fr': {
    "5G core network: Open5GS and UERANSIM": "Cœur de réseau 5G : Open5GS et UERANSIM",
    "**Contents**\n": """**Sommaire**
""",
    "A 5G network in one page": "Un réseau 5G en une page",
    """
A mobile network has two halves. The **radio access network** (RAN) is made of base stations, called **gNB** in
5G, which talk to the phones over the air. The **core** (5GC) is the operator's data centre: it knows the
subscribers, authenticates them, gives them addresses and carries their packets to the data networks (the
Internet, a company network, a telephony platform). A phone is a **UE** (user equipment).

This lab is about a **5G standalone** (SA) core: everything is 5G, nothing is borrowed from a 4G core.

The core is not one program. It is a set of **network functions**, each a daemon with one job, and two kinds
of traffic that never mix:

- the **control plane**: signalling (a phone registers, asks for a session, moves);
- the **user plane**: the packets of the subscribers.

| Function | Its job |
|---|---|
| **AMF** | access and mobility: the door of the core. Every gNB and every phone talks to it; it handles registration and hands session requests to an SMF |
| **SMF** | sessions: chooses a UPF, allocates the address of the phone, programs the UPF |
| **UPF** | user plane: the router of the subscribers' packets, between the gNBs and the data networks |
| **AUSF** | authentication of the subscriber |
| **UDM** | subscriber data: computes authentication vectors, deciphers concealed identities |
| **UDR** | the repository behind UDM and PCF: here a MongoDB database |
| **PCF** | policies: quality of service, rates |
| **NSSF** | slices: which slice a phone may use |
| **NRF** | the directory: every function registers there and looks the others up |
| **SCP** | a proxy between functions: they send their requests to it, and it finds and reaches the right one |
| **BSF** | binding: remembers which PCF serves a session |

The links between these elements have names, which the standards call **reference points**:

```
 UE ---(radio)--- gNB ----- N2 (control: NGAP over SCTP) ----- AMF ---+
  :                |                                                  |  SBI: HTTP/2 between
  : N1 (NAS, sent  |                                           SMF ---+  the functions of the
  : through the    |                                            |        control plane
  : gNB to the AMF)|                                  N4 (PFCP) |
                   +------- N3 (user: GTP-U) ----------------- UPF ----- N6 ----- data network
```

| Reference point | Between | Protocol | Port |
|---|---|---|---|
| **N1** | UE and AMF | NAS (carried inside N2) | |
| **N2** | gNB and AMF | NGAP over SCTP | 38412 |
| **N3** | gNB and UPF | GTP-U over UDP | 2152 |
| **N4** | SMF and UPF | PFCP over UDP | 8805 |
| **N6** | UPF and the data network | plain IP | |
| **SBI** | the functions of the control plane | HTTP/2 (JSON) | 7777 in Open5GS |

Keep this drawing in mind: every part of the lab is one piece of it.
""": """
Un réseau mobile a deux moitiés. Le **réseau d'accès radio** (RAN) est fait de stations de base, appelées **gNB**
en 5G, qui parlent aux téléphones par radio. Le **cœur** (5GC) est le centre de données de l'opérateur : il connaît
les abonnés, les authentifie, leur donne des adresses et transporte leurs paquets vers les réseaux de données
(Internet, le réseau d'une entreprise, une plateforme de téléphonie). Un téléphone est un **UE** (équipement
utilisateur).

Ce TP porte sur un cœur **5G autonome** (SA, *standalone*) : tout est en 5G, rien n'est emprunté à un cœur 4G.

Le cœur n'est pas un seul programme. C'est un ensemble de **fonctions réseau**, chacune un démon chargé d'une
seule tâche, et deux sortes de trafic qui ne se mélangent jamais :

- le **plan de contrôle** : la signalisation (un téléphone s'enregistre, demande une session, se déplace) ;
- le **plan utilisateur** : les paquets des abonnés.

| Fonction | Son rôle |
|---|---|
| **AMF** | accès et mobilité : la porte d'entrée du cœur. Chaque gNB et chaque téléphone lui parle ; il gère l'enregistrement et confie les demandes de session à un SMF |
| **SMF** | sessions : choisit un UPF, attribue l'adresse du téléphone, programme l'UPF |
| **UPF** | plan utilisateur : le routeur des paquets des abonnés, entre les gNB et les réseaux de données |
| **AUSF** | authentification de l'abonné |
| **UDM** | données des abonnés : calcule les vecteurs d'authentification, déchiffre les identités dissimulées |
| **UDR** | le référentiel derrière l'UDM et le PCF : ici une base de données MongoDB |
| **PCF** | politiques : qualité de service, débits |
| **NSSF** | tranches : quelle tranche un téléphone peut utiliser |
| **NRF** | l'annuaire : chaque fonction s'y enregistre et y cherche les autres |
| **SCP** | un proxy entre les fonctions : elles lui envoient leurs requêtes, et il trouve et joint la bonne |
| **BSF** | liaison : retient quel PCF sert une session |

Les liens entre ces éléments ont des noms, que les normes appellent **points de référence** :

```
 UE ---(radio)--- gNB ----- N2 (contrôle : NGAP sur SCTP) ---- AMF ---+
  :                |                                                  |  SBI : HTTP/2 entre
  : N1 (NAS, envoyé|                                           SMF ---+  les fonctions du
  : à l'AMF via le |                                            |        plan de contrôle
  : gNB)           |                                  N4 (PFCP) |
                   +------- N3 (utilisateur : GTP-U) --------- UPF --- N6 --- réseau de données
```

| Point de référence | Entre | Protocole | Port |
|---|---|---|---|
| **N1** | l'UE et l'AMF | NAS (transporté dans N2) | |
| **N2** | le gNB et l'AMF | NGAP sur SCTP | 38412 |
| **N3** | le gNB et l'UPF | GTP-U sur UDP | 2152 |
| **N4** | le SMF et l'UPF | PFCP sur UDP | 8805 |
| **N6** | l'UPF et le réseau de données | IP simple | |
| **SBI** | les fonctions du plan de contrôle | HTTP/2 (JSON) | 7777 dans Open5GS |

Gardez ce dessin en tête : chaque partie du TP en est un morceau.
""",
    "Names and identities": "Noms et identités",
    """
| Name | What it is | Example |
|---|---|---|
| **PLMN** | the operator's network: a country code (**MCC**, 3 digits) and a network code (**MNC**, 2 or 3 digits) | `999/70` |
| **IMSI** | the identity of a SIM card: MCC + MNC + a subscriber number (**MSIN**), 15 digits at most | `999700000000001` |
| **SUPI** | the 5G name of that permanent identity | `imsi-999700000000001` |
| **SUCI** | the SUPI concealed for the radio (section @@ref:suci@@) | `suci-0-999-70-0000-1-1-…` |
| **K** | the secret key of the SIM, 128 bits, known to the SIM and the operator only | 32 hexadecimal digits |
| **OP**, **OPc** | the operator's key, and its form derived for one SIM (section @@ref:subscribers@@) | 32 hexadecimal digits |
| **TAC** | tracking area code: a group of cells; with the PLMN it makes a **TAI** | `1` |
| **NCI** | NR cell identity, 36 bits; its first bits are the **gNB id** | `0x000000010` |
| **GUAMI** | the identity of an AMF: PLMN + region, set and pointer | |
| **DNN** | data network name: which network a session leads to (the APN of 4G) | `internet` |
| **S-NSSAI** | a slice: a type (**SST**, 1 = broadband) and optionally a differentiator (**SD**, 6 hexadecimal digits) | `SST 1`, `SST 1 SD 000001` |

The country codes `001` and `999` are reserved for tests and private networks: no real operator uses them.

A **PDU session** is the 5G word for a data connection of a phone: one DNN, one slice, one IP address. A phone
may hold several at once.
""": """
| Nom | Ce que c'est | Exemple |
|---|---|---|
| **PLMN** | le réseau de l'opérateur : un code de pays (**MCC**, 3 chiffres) et un code de réseau (**MNC**, 2 ou 3 chiffres) | `999/70` |
| **IMSI** | l'identité d'une carte SIM : MCC + MNC + un numéro d'abonné (**MSIN**), 15 chiffres au plus | `999700000000001` |
| **SUPI** | le nom 5G de cette identité permanente | `imsi-999700000000001` |
| **SUCI** | le SUPI dissimulé pour la radio (section @@ref:suci@@) | `suci-0-999-70-0000-1-1-…` |
| **K** | la clé secrète de la SIM, 128 bits, connue de la SIM et de l'opérateur seulement | 32 chiffres hexadécimaux |
| **OP**, **OPc** | la clé de l'opérateur, et sa forme dérivée pour une SIM (section @@ref:subscribers@@) | 32 chiffres hexadécimaux |
| **TAC** | code de zone de suivi : un groupe de cellules ; avec le PLMN il forme un **TAI** | `1` |
| **NCI** | identité de cellule NR, 36 bits ; ses premiers bits sont le **gNB id** | `0x000000010` |
| **GUAMI** | l'identité d'un AMF : PLMN + région, ensemble et pointeur | |
| **DNN** | nom de réseau de données : le réseau auquel mène une session (l'APN de la 4G) | `internet` |
| **S-NSSAI** | une tranche : un type (**SST**, 1 = haut débit) et éventuellement un différenciateur (**SD**, 6 chiffres hexadécimaux) | `SST 1`, `SST 1 SD 000001` |

Les codes de pays `001` et `999` sont réservés aux tests et aux réseaux privés : aucun opérateur réel ne les
utilise.

Une **session PDU** est le nom 5G d'une connexion de données d'un téléphone : un DNN, une tranche, une adresse IP.
Un téléphone peut en tenir plusieurs à la fois.
""",
    "The tools of the lab": "Les outils du TP",
    """
**Open5GS** is a free implementation of the core. Each function is one daemon:

| Function | Unit | Configuration | Log |
|---|---|---|---|
| AMF | `open5gs-amfd` | `/etc/open5gs/amf.yaml` | `/var/log/open5gs/amf.log` |
| SMF | `open5gs-smfd` | `/etc/open5gs/smf.yaml` | `/var/log/open5gs/smf.log` |
| UPF | `open5gs-upfd` | `/etc/open5gs/upf.yaml` | `/var/log/open5gs/upf.log` |

and the same pattern for `nrf`, `scp`, `ausf`, `udm`, `udr`, `pcf`, `nssf`, `bsf`. The files the packages
install describe a whole core on one machine: every function listens on its own loopback address
(`127.0.0.5` for the AMF, `127.0.0.4` for the SMF, `127.0.0.7` for the UPF, `127.0.0.10` for the NRF,
`127.0.0.200` for the SCP…) and the PLMN is `999/70`. A daemon reads its file when it starts:

```bash
systemctl restart open5gs-amfd        # after every change of amf.yaml
systemctl enable open5gs-amfd         # started at boot
systemctl status open5gs-amfd
tail -f /var/log/open5gs/amf.log
```

The files are YAML: the indentation is the structure, with spaces only. A daemon that cannot read its file ends
at once, and systemd starts it again every few seconds: `systemctl status open5gs-amfd` says
`activating (auto-restart)`, and `journalctl -u open5gs-amfd -n 20` shows the `Parser error` with the line of
the file (the log file does not have it).

The AMF and the SMF also answer a few questions over HTTP, on the address of the `metrics` section of their
file, in JSON:

```bash
curl -s http://127.0.0.5:9090/gnb-info | jq .     # the AMF: the gNBs it accepted
curl -s http://127.0.0.5:9090/ue-info | jq .      # the AMF: the phones it knows
curl -s http://127.0.0.4:9090/pdu-info | jq .     # an SMF: the PDU sessions it holds now
```

**UERANSIM** simulates the radio side: `nr-gnb` is a gNB, `nr-ue` a phone. The radio itself is replaced by
UDP packets between the two (port 4997), everything above is the real protocol stack.

| Program | Unit | Configuration |
|---|---|---|
| `nr-gnb` | `ueransim-gnb` | `/etc/ueransim/gnb.yaml` |
| `nr-ue` | `ueransim-ue` | `/etc/ueransim/ue.yaml` |

`journalctl -u ueransim-gnb -f` shows what the gNB does. `nr-cli` asks a running gNB or phone, on its own
machine:

```bash
nr-cli --dump                                   # the names of the nodes running here
nr-cli UERANSIM-gnb-999-70-1 -e info            # a gNB: its identity and its addresses
nr-cli UERANSIM-gnb-999-70-1 -e amf-list        # the AMFs it was given, each with an id
nr-cli UERANSIM-gnb-999-70-1 -e 'amf-info 2'    # that AMF: state: CONNECTED once the NG Setup is accepted
nr-cli UERANSIM-gnb-999-70-1 -e ue-list
nr-cli imsi-999700000000001 -e status           # a phone: registered?
nr-cli imsi-999700000000001 -e ps-list          # its PDU sessions
```

Four behaviours of the simulator matter in this lab:

- a gNB tries its AMF **once**, when it starts. If the AMF does not answer or refuses, the gNB stays up
  without AMF and never tries again: `systemctl restart ueransim-gnb` once the cause is fixed;
- a gNB whose AMF restarts loses it and does not come back either: restart the gNB after its AMF;
- to know whether a gNB has its AMF, ask `amf-info`: the `is-ngap-up` line of `-e status` becomes `true` at
  the first accepted NG Setup and stays `true` when the AMF goes away;
- a phone whose registration is refused stops trying as well: `systemctl restart ueransim-ue`.

**tshark** reads every protocol of the lab: `ngap`, `nas-5gs`, `pfcp`, `gtp`, and the simulated radio (`rls`).
A capture shows only what happens while it runs: start it, then make things happen in another terminal.
""": """
**Open5GS** est une implémentation libre du cœur. Chaque fonction est un démon :

| Fonction | Unité | Configuration | Fichier journal |
|---|---|---|---|
| AMF | `open5gs-amfd` | `/etc/open5gs/amf.yaml` | `/var/log/open5gs/amf.log` |
| SMF | `open5gs-smfd` | `/etc/open5gs/smf.yaml` | `/var/log/open5gs/smf.log` |
| UPF | `open5gs-upfd` | `/etc/open5gs/upf.yaml` | `/var/log/open5gs/upf.log` |

et de même pour `nrf`, `scp`, `ausf`, `udm`, `udr`, `pcf`, `nssf`, `bsf`. Les fichiers que les paquets
installent décrivent un cœur entier sur une seule machine : chaque fonction écoute sur sa propre adresse de bouclage
(`127.0.0.5` pour l'AMF, `127.0.0.4` pour le SMF, `127.0.0.7` pour l'UPF, `127.0.0.10` pour le NRF,
`127.0.0.200` pour le SCP…) et le PLMN est `999/70`. Un démon lit son fichier à son démarrage :

```bash
systemctl restart open5gs-amfd        # après chaque modification de amf.yaml
systemctl enable open5gs-amfd         # lancé au démarrage de la machine
systemctl status open5gs-amfd
tail -f /var/log/open5gs/amf.log
```

Les fichiers sont en YAML : l'indentation est la structure, avec des espaces seulement. Un démon qui ne peut pas
lire son fichier s'arrête aussitôt, et systemd le relance toutes les quelques secondes :
`systemctl status open5gs-amfd` dit `activating (auto-restart)`, et `journalctl -u open5gs-amfd -n 20` montre le
`Parser error` avec la ligne du fichier (le fichier journal ne l'a pas).

L'AMF et le SMF répondent aussi à quelques questions en HTTP, à l'adresse de la section `metrics` de leur
fichier, en JSON :

```bash
curl -s http://127.0.0.5:9090/gnb-info | jq .     # l'AMF : les gNB qu'il a acceptés
curl -s http://127.0.0.5:9090/ue-info | jq .      # l'AMF : les téléphones qu'il connaît
curl -s http://127.0.0.4:9090/pdu-info | jq .     # un SMF : les sessions PDU qu'il tient en ce moment
```

**UERANSIM** simule le côté radio : `nr-gnb` est un gNB, `nr-ue` un téléphone. La radio elle-même est remplacée
par des paquets UDP entre les deux (port 4997), tout ce qui est au-dessus est la vraie pile de protocoles.

| Programme | Unité | Configuration |
|---|---|---|
| `nr-gnb` | `ueransim-gnb` | `/etc/ueransim/gnb.yaml` |
| `nr-ue` | `ueransim-ue` | `/etc/ueransim/ue.yaml` |

`journalctl -u ueransim-gnb -f` montre ce que fait le gNB. `nr-cli` interroge un gNB ou un téléphone en marche,
sur sa propre machine :

```bash
nr-cli --dump                                   # les noms des nœuds qui tournent ici
nr-cli UERANSIM-gnb-999-70-1 -e info            # un gNB : son identité et ses adresses
nr-cli UERANSIM-gnb-999-70-1 -e amf-list        # les AMF qu'on lui a donnés, chacun avec un id
nr-cli UERANSIM-gnb-999-70-1 -e 'amf-info 2'    # cet AMF : state: CONNECTED une fois le NG Setup accepté
nr-cli UERANSIM-gnb-999-70-1 -e ue-list
nr-cli imsi-999700000000001 -e status           # un téléphone : enregistré ?
nr-cli imsi-999700000000001 -e ps-list          # ses sessions PDU
```

Quatre comportements du simulateur comptent dans ce TP :

- un gNB essaie son AMF **une seule fois**, à son démarrage. Si l'AMF ne répond pas ou refuse, le gNB reste en
  marche sans AMF et n'essaie plus jamais : `systemctl restart ueransim-gnb` une fois la cause corrigée ;
- un gNB dont l'AMF redémarre le perd et ne revient pas non plus : redémarrez le gNB après son AMF ;
- pour savoir si un gNB a son AMF, demandez `amf-info` : la ligne `is-ngap-up` de `-e status` passe à `true` au
  premier NG Setup accepté et reste à `true` quand l'AMF s'en va ;
- un téléphone dont l'enregistrement est refusé cesse lui aussi d'essayer : `systemctl restart ueransim-ue`.

**tshark** lit tous les protocoles du TP : `ngap`, `nas-5gs`, `pfcp`, `gtp`, et la radio simulée (`rls`).
Une capture ne montre que ce qui se passe pendant qu'elle tourne : lancez-la, puis provoquez les événements dans
un autre terminal.
""",
    "Subscribers": "Les abonnés",
    """
The operator knows a SIM card by a document in its database. Open5GS keeps it in MongoDB, database `open5gs`,
collection `subscribers`. The script `open5gs-dbctl` writes these documents:

```bash
open5gs-dbctl showfiltered                                   # IMSI, K, OPc, DNN and address of each subscriber
open5gs-dbctl showpretty                                     # the whole documents
open5gs-dbctl add 999700000000001 <K> <OPc>                  # DNN internet, slice SST 1
open5gs-dbctl add_ue_with_apn 999700000000001 <K> <OPc> web  # another DNN
open5gs-dbctl add_ue_with_slice 999700000000001 <K> <OPc> web 1 000001    # DNN, SST, SD
open5gs-dbctl static_ip 999700000000001 10.45.0.50           # always this address
open5gs-dbctl ambr_speed 999700000000001 50 2 10 2           # 50 Mbit/s down, 10 Mbit/s up
open5gs-dbctl remove 999700000000001
open5gs-dbctl help
```

In `ambr_speed`, each rate is a value and a unit: `0` bit/s, `1` kbit/s, `2` Mbit/s, `3` Gbit/s. The **AMBR**
(aggregate maximum bit rate) is the ceiling of what a subscriber may send and receive; a new subscriber gets
1 Gbit/s each way.

A static address is given as it is written, without a look at who else holds it. An operator therefore keeps a
part of each pool for the static addresses, away from those the SMF hands out by itself (the `range` of a pool
in `smf.yaml`). The static addresses of this lab are in such a reserved part.

A document looks like this (shortened), here after `static_ip` and `ambr_speed`:

```javascript
{
  imsi: '999700000000001',
  security: { k: '465B5CE8…', op: null, opc: 'E8ED289D…', amf: '8000' },
  ambr: { downlink: { value: 50, unit: 2 }, uplink: { value: 10, unit: 2 } },
  slice: [ {
    sst: 1, default_indicator: true,
    session: [ { name: 'internet', type: 3,
                 ambr: { downlink: { value: 50, unit: 2 }, uplink: { value: 10, unit: 2 } },
                 ue: { ipv4: '10.45.0.50' } } ]
  } ]
}
```

A slice with a differentiator has `sd: '000001'` beside its `sst`.

`mongosh` is the shell of the database, for what the script does not do:

```bash
mongosh --quiet open5gs --eval 'db.subscribers.find({imsi: "999700000000001"}, {security: 1})'
mongosh --quiet open5gs --eval 'db.subscribers.updateOne({imsi: "999700000000001"}, {$set: {"security.amf": "8000"}})'
```

**OP or OPc?** The authentication algorithm (Milenage) mixes the key K of the SIM with a key of the operator.
**OP** is that key, the same for every SIM of the operator. **OPc** is derived from OP and K
(OPc = AES(K, OP) xor OP): it is different on each SIM, and it is what a SIM usually stores, so that
opening one SIM does not give the operator's key. A subscriber document holds one or the other: `opc` with
`op: null`, or `op` with `opc: null`. Both sides must agree on which of the two a value is: an OP stored as an
OPc gives a wrong result, and the authentication fails exactly as with a wrong K.

The core reads the database when a phone registers: a change applies to the next registration, without
restarting anything.
""": """
L'opérateur connaît une carte SIM par un document de sa base de données. Open5GS le garde dans MongoDB, base
`open5gs`, collection `subscribers`. Le script `open5gs-dbctl` écrit ces documents :

```bash
open5gs-dbctl showfiltered                                   # IMSI, K, OPc, DNN et adresse de chaque abonné
open5gs-dbctl showpretty                                     # les documents entiers
open5gs-dbctl add 999700000000001 <K> <OPc>                  # DNN internet, tranche SST 1
open5gs-dbctl add_ue_with_apn 999700000000001 <K> <OPc> web  # un autre DNN
open5gs-dbctl add_ue_with_slice 999700000000001 <K> <OPc> web 1 000001    # DNN, SST, SD
open5gs-dbctl static_ip 999700000000001 10.45.0.50           # toujours cette adresse
open5gs-dbctl ambr_speed 999700000000001 50 2 10 2           # 50 Mbit/s descendant, 10 Mbit/s montant
open5gs-dbctl remove 999700000000001
open5gs-dbctl help
```

Dans `ambr_speed`, chaque débit est une valeur et une unité : `0` bit/s, `1` kbit/s, `2` Mbit/s, `3` Gbit/s.
L'**AMBR** (débit maximal agrégé) est le plafond de ce qu'un abonné peut envoyer et recevoir ; un nouvel abonné
reçoit 1 Gbit/s dans chaque sens.

Une adresse fixe est donnée telle qu'elle est écrite, sans regarder qui d'autre la détient. Un opérateur garde
donc une partie de chaque pool pour les adresses fixes, à l'écart de celles que le SMF distribue de lui-même (la
plage `range` d'un pool dans `smf.yaml`). Les adresses fixes de ce TP sont dans une telle partie réservée.

Un document ressemble à ceci (abrégé), ici après `static_ip` et `ambr_speed` :

```javascript
{
  imsi: '999700000000001',
  security: { k: '465B5CE8…', op: null, opc: 'E8ED289D…', amf: '8000' },
  ambr: { downlink: { value: 50, unit: 2 }, uplink: { value: 10, unit: 2 } },
  slice: [ {
    sst: 1, default_indicator: true,
    session: [ { name: 'internet', type: 3,
                 ambr: { downlink: { value: 50, unit: 2 }, uplink: { value: 10, unit: 2 } },
                 ue: { ipv4: '10.45.0.50' } } ]
  } ]
}
```

Une tranche avec un différenciateur a `sd: '000001'` à côté de son `sst`.

`mongosh` est le shell de la base de données, pour ce que le script ne fait pas :

```bash
mongosh --quiet open5gs --eval 'db.subscribers.find({imsi: "999700000000001"}, {security: 1})'
mongosh --quiet open5gs --eval 'db.subscribers.updateOne({imsi: "999700000000001"}, {$set: {"security.amf": "8000"}})'
```

**OP ou OPc ?** L'algorithme d'authentification (Milenage) mélange la clé K de la SIM avec une clé de l'opérateur.
**OP** est cette clé, la même pour toutes les SIM de l'opérateur. **OPc** est dérivé de OP et de K
(OPc = AES(K, OP) xor OP) : il est différent sur chaque SIM, et c'est ce qu'une SIM stocke d'habitude, de sorte
qu'ouvrir une SIM ne donne pas la clé de l'opérateur. Un document d'abonné contient l'un ou l'autre : `opc` avec
`op: null`, ou `op` avec `opc: null`. Les deux côtés doivent s'accorder sur ce qu'est une valeur, OP ou OPc : un OP
stocké comme un OPc donne un résultat faux, et l'authentification échoue exactement comme avec un K faux.

Le cœur lit la base de données quand un téléphone s'enregistre : une modification s'applique au prochain
enregistrement, sans rien redémarrer.
""",
    "N2: a gNB and its AMF": "N2 : un gNB et son AMF",
    """
A gNB opens an **SCTP** association to the AMF (port 38412) and sends an **NG Setup Request**: who it is (its
global gNB id, its name), and for each tracking area it serves, the PLMNs and the slices it offers. The AMF
answers:

- **NG Setup Response** (its name, its GUAMI, the PLMNs and slices it supports) when it serves that PLMN, that
  tracking area and at least one of those slices;
- **NG Setup Failure** otherwise, with a cause. Open5GS gives the same cause, `unknown-PLMN-or-SNPN`, for a
  PLMN and for a tracking area it does not serve.

The AMF's side, in `/etc/open5gs/amf.yaml`:

```yaml
amf:
  ngap:
    server:
      - address: 192.0.2.5          # where the gNBs connect (N2)
  guami:
    - plmn_id:
        mcc: 999
        mnc: 70
      amf_id:
        region: 2
        set: 1
  tai:
    - plmn_id:
        mcc: 999
        mnc: 70
      tac: [1, 2]                   # one value, or a list
  plmn_support:
    - plmn_id:
        mcc: 999
        mnc: 70
      s_nssai:
        - sst: 1
  amf_name: open5gs-amf0
```

The PLMN is written three times: the identity of the AMF (`guami`), the tracking areas it serves (`tai`) and
the slices it supports (`plmn_support`). The rest of the file (`sbi`, `metrics`, `security`, `time`…) can stay
as it is. The log tells where the AMF listens (`ngap_server() [192.0.2.5]:38412`) and each gNB that connects
(`gNB-N2 accepted[192.0.2.10]`: the SCTP association, before the NG Setup is judged).

The gNB's side, in `/etc/ueransim/gnb.yaml`:

```yaml
mcc: '999'
mnc: '70'
nci: '0x000000010'    # the cell identity, 36 bits
idLength: 32          # how many of its first bits are the gNB id
tac: 1
linkIp: 192.0.2.10    # the simulated radio: where the phones reach this gNB
ngapIp: 192.0.2.10    # its N2 address
gtpIp: 192.0.2.10     # its N3 address: where the UPF sends the packets for its phones
amfConfigs:
  - address: 192.0.2.5
    port: 38412
slices:
  - sst: 1
ignoreStreamIds: true
```

With `idLength: 32` the gNB id is the cell identity without its last hexadecimal digit: `0x000000010` gives
gNB id `0x00000001`. UERANSIM names the node `UERANSIM-gnb-<mcc>-<mnc>-<gNB id>`, the three as decimal numbers:
`UERANSIM-gnb-999-70-1`.

What the gNB's journal says:

| Message | Meaning |
|---|---|
| `NG Setup procedure is successful` | the AMF accepted this gNB |
| `SCTP could not connect: Connection refused` | a machine is at the address of `amfConfigs`, and no AMF listens there on port 38412 |
| nothing after `Trying to establish SCTP connection...`, and `nr-cli` answers `unable process command` | nobody is at that address: the gNB waits |
| `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN` | the AMF does not serve the PLMN or the tracking area of this gNB |

The AMF's log is more precise than the cause it sends: after `NG-Setup failure:` it says
`globalGNB_ID PLMN-ID is foreign` or `Cannot find Served TAI. Check 'amf.tai' configuration`.

To see what happens on N2, on the AMF's machine:

```bash
tshark -i eth0 -f sctp -Y ngap                                   # one line per NGAP message
tshark -i eth0 -f sctp -Y 'ngap.procedureCode == 21' -V          # the NG Setup messages, decoded
cat /proc/net/sctp/eps                                           # the SCTP sockets that listen
cat /proc/net/sctp/assocs                                        # the SCTP associations
```
""": """
Un gNB ouvre une association **SCTP** vers l'AMF (port 38412) et envoie un **NG Setup Request** : qui il est (son
gNB id global, son nom), et pour chaque zone de suivi qu'il dessert, les PLMN et les tranches qu'il propose. L'AMF
répond :

- **NG Setup Response** (son nom, son GUAMI, les PLMN et les tranches qu'il prend en charge) quand il dessert ce
  PLMN, cette zone de suivi et au moins une de ces tranches ;
- **NG Setup Failure** sinon, avec une cause. Open5GS donne la même cause, `unknown-PLMN-or-SNPN`, pour un
  PLMN et pour une zone de suivi qu'il ne dessert pas.

Le côté de l'AMF, dans `/etc/open5gs/amf.yaml` :

```yaml
amf:
  ngap:
    server:
      - address: 192.0.2.5          # où les gNB se connectent (N2)
  guami:
    - plmn_id:
        mcc: 999
        mnc: 70
      amf_id:
        region: 2
        set: 1
  tai:
    - plmn_id:
        mcc: 999
        mnc: 70
      tac: [1, 2]                   # une valeur, ou une liste
  plmn_support:
    - plmn_id:
        mcc: 999
        mnc: 70
      s_nssai:
        - sst: 1
  amf_name: open5gs-amf0
```

Le PLMN est écrit trois fois : l'identité de l'AMF (`guami`), les zones de suivi qu'il dessert (`tai`) et
les tranches qu'il prend en charge (`plmn_support`). Le reste du fichier (`sbi`, `metrics`, `security`, `time`…)
peut rester tel quel. Le fichier journal dit où l'AMF écoute (`ngap_server() [192.0.2.5]:38412`) et signale chaque
gNB qui se connecte (`gNB-N2 accepted[192.0.2.10]` : l'association SCTP, avant que le NG Setup soit jugé).

Le côté du gNB, dans `/etc/ueransim/gnb.yaml` :

```yaml
mcc: '999'
mnc: '70'
nci: '0x000000010'    # l'identité de la cellule, 36 bits
idLength: 32          # combien de ses premiers bits forment le gNB id
tac: 1
linkIp: 192.0.2.10    # la radio simulée : où les téléphones joignent ce gNB
ngapIp: 192.0.2.10    # son adresse N2
gtpIp: 192.0.2.10     # son adresse N3 : où l'UPF envoie les paquets pour ses téléphones
amfConfigs:
  - address: 192.0.2.5
    port: 38412
slices:
  - sst: 1
ignoreStreamIds: true
```

Avec `idLength: 32` le gNB id est l'identité de la cellule sans son dernier chiffre hexadécimal : `0x000000010`
donne le gNB id `0x00000001`. UERANSIM nomme le nœud `UERANSIM-gnb-<mcc>-<mnc>-<gNB id>`, les trois en nombres
décimaux : `UERANSIM-gnb-999-70-1`.

Ce que dit le journal du gNB :

| Message | Signification |
|---|---|
| `NG Setup procedure is successful` | l'AMF a accepté ce gNB |
| `SCTP could not connect: Connection refused` | une machine est à l'adresse de `amfConfigs`, et aucun AMF n'y écoute sur le port 38412 |
| rien après `Trying to establish SCTP connection...`, et `nr-cli` répond `unable process command` | personne n'est à cette adresse : le gNB attend |
| `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN` | l'AMF ne dessert pas le PLMN ou la zone de suivi de ce gNB |

Le fichier journal de l'AMF est plus précis que la cause qu'il envoie : après `NG-Setup failure:` il dit
`globalGNB_ID PLMN-ID is foreign` ou `Cannot find Served TAI. Check 'amf.tai' configuration`.

Pour voir ce qui se passe sur N2, sur la machine de l'AMF :

```bash
tshark -i eth0 -f sctp -Y ngap                                   # une ligne par message NGAP
tshark -i eth0 -f sctp -Y 'ngap.procedureCode == 21' -V          # les messages NG Setup, décodés
cat /proc/net/sctp/eps                                           # les sockets SCTP qui écoutent
cat /proc/net/sctp/assocs                                        # les associations SCTP
```
""",
    "Registration and PDU sessions": "Enregistrement et sessions PDU",
    """
When a phone is switched on:

1. it finds a cell of its PLMN and sends a **Registration Request** with its identity (a SUCI) and the slices
   it wants;
2. the core **authenticates** it (5G-AKA): the UDM computes a challenge from K and OPc, the AMF sends it, the
   SIM checks that the network knows its key (the `AUTN` value) and answers; each side has proven itself to the
   other;
3. the phone and the AMF start **ciphering and integrity** (security mode);
4. the AMF reads the subscription, checks the slices and sends **Registration Accept**.

The phone is now registered, without any address. For each data network it wants, it asks for a **PDU
session**: a DNN and a slice. The AMF finds an SMF for that slice and DNN, the SMF checks the subscription,
chooses a UPF, takes an address in the pool of the DNN (or the static address of the subscriber), programs the
UPF over N4, and the gNB and the UPF open a tunnel between them (N3). The phone receives its address.

The phone's side, in `/etc/ueransim/ue.yaml`:

```yaml
supi: 'imsi-999700000000001'
mcc: '999'
mnc: '70'
key: '465B5CE8B199B49FAA5F0A2EE238A6BC'
op: 'E8ED289DEBA952E4283B54E88E6183CA'
opType: 'OPC'                 # what the value of op is: 'OPC' or 'OP'
gnbSearchList:
  - 192.0.2.10                # the linkIp of the gNBs to try
sessions:
  - type: 'IPv4'
    apn: 'internet'           # the DNN
    slice:
      sst: 1
configured-nssai:             # the slices the phone knows for this PLMN
  - sst: 1
```

A slice with a differentiator is written `sst: 1` and `sd: 0x000001` (a number, without quotes), in the
session and in `configured-nssai`. Each entry of `sessions` is a PDU session the phone asks for by itself once
registered; the other keys of the file can stay as they are.

For each session `nr-ue` creates an interface `uesimtun0`, `uesimtun1`… with the address it received, and a
routing rule that sends what comes **from** that address through the tunnel:

```bash
nr-cli imsi-999700000000001 -e status       # mm-state: MM-REGISTERED/NORMAL-SERVICE
nr-cli imsi-999700000000001 -e ps-list      # state, apn, address of each session
ip -br addr show                            # uesimtun0, uesimtun1
ping -I uesimtun0 10.45.0.1                 # through one session
curl --interface uesimtun0 http://198.51.100.80/
ip route add 198.51.100.0/24 dev uesimtun0  # this network through that session, for every program
```

The interfaces and the routes through them disappear when the phone stops: after a restart of `ueransim-ue`
the routes are to be set again.

When something goes wrong, the phone's journal (`journalctl -u ueransim-ue`) tells where:

| Message of the phone | Usual meaning |
|---|---|
| `PLMN selection failure, no cells in coverage` | no gNB answers at the addresses of `gnbSearchList` |
| `No PLMN could be selected`, then `LIMITED-SERVICE` | a cell answers, with another PLMN than the phone's |
| `AUTN validation MAC mismatch`, `Authentication Reject received` | the SIM and the database disagree on K, or on OP / OPc |
| `Initial Registration failed [FIVEG_SERVICES_NOT_ALLOWED]` | the core does not know this subscriber |
| `MM status received with cause [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]`, the session stays `PS-ACTIVE-PENDING` | the DNN or the slice of the session is not in the subscription |
| `PDU Session Establishment Reject received [NETWORK_FAILURE]` | the SMF of this DNN has no UPF |
| `SM forwarding failure … cause[PAYLOAD_NOT_FORWARDED]` | the AMF found no SMF for this slice and DNN |
""": """
Quand un téléphone est allumé :

1. il trouve une cellule de son PLMN et envoie un **Registration Request** avec son identité (un SUCI) et les
   tranches qu'il veut ;
2. le cœur l'**authentifie** (5G-AKA) : l'UDM calcule un défi à partir de K et de OPc, l'AMF l'envoie, la
   SIM vérifie que le réseau connaît sa clé (la valeur `AUTN`) et répond ; chaque côté a prouvé à l'autre qui il
   est ;
3. le téléphone et l'AMF activent le **chiffrement et l'intégrité** (*security mode*) ;
4. l'AMF lit l'abonnement, vérifie les tranches et envoie **Registration Accept**.

Le téléphone est maintenant enregistré, sans aucune adresse. Pour chaque réseau de données qu'il veut, il demande
une **session PDU** : un DNN et une tranche. L'AMF trouve un SMF pour cette tranche et ce DNN, le SMF vérifie
l'abonnement, choisit un UPF, prend une adresse dans le pool du DNN (ou l'adresse fixe de l'abonné), programme
l'UPF par N4, et le gNB et l'UPF ouvrent un tunnel entre eux (N3). Le téléphone reçoit son adresse.

Le côté du téléphone, dans `/etc/ueransim/ue.yaml` :

```yaml
supi: 'imsi-999700000000001'
mcc: '999'
mnc: '70'
key: '465B5CE8B199B49FAA5F0A2EE238A6BC'
op: 'E8ED289DEBA952E4283B54E88E6183CA'
opType: 'OPC'                 # ce qu'est la valeur de op : 'OPC' ou 'OP'
gnbSearchList:
  - 192.0.2.10                # le linkIp des gNB à essayer
sessions:
  - type: 'IPv4'
    apn: 'internet'           # le DNN
    slice:
      sst: 1
configured-nssai:             # les tranches que le téléphone connaît pour ce PLMN
  - sst: 1
```

Une tranche avec un différenciateur s'écrit `sst: 1` et `sd: 0x000001` (un nombre, sans guillemets), dans la
session et dans `configured-nssai`. Chaque entrée de `sessions` est une session PDU que le téléphone demande de
lui-même une fois enregistré ; les autres clés du fichier peuvent rester telles quelles.

Pour chaque session `nr-ue` crée une interface `uesimtun0`, `uesimtun1`… avec l'adresse qu'il a reçue, et une
règle de routage qui envoie par le tunnel ce qui vient **de** cette adresse :

```bash
nr-cli imsi-999700000000001 -e status       # mm-state: MM-REGISTERED/NORMAL-SERVICE
nr-cli imsi-999700000000001 -e ps-list      # état, apn, adresse de chaque session
ip -br addr show                            # uesimtun0, uesimtun1
ping -I uesimtun0 10.45.0.1                 # par une session
curl --interface uesimtun0 http://198.51.100.80/
ip route add 198.51.100.0/24 dev uesimtun0  # ce réseau par cette session, pour tous les programmes
```

Les interfaces et les routes qui passent par elles disparaissent quand le téléphone s'arrête : après un
redémarrage de `ueransim-ue` les routes sont à remettre.

Quand quelque chose ne va pas, le journal du téléphone (`journalctl -u ueransim-ue`) dit où :

| Message du téléphone | Signification habituelle |
|---|---|
| `PLMN selection failure, no cells in coverage` | aucun gNB ne répond aux adresses de `gnbSearchList` |
| `No PLMN could be selected`, puis `LIMITED-SERVICE` | une cellule répond, avec un autre PLMN que celui du téléphone |
| `AUTN validation MAC mismatch`, `Authentication Reject received` | la SIM et la base de données ne s'accordent pas sur K, ou sur OP / OPc |
| `Initial Registration failed [FIVEG_SERVICES_NOT_ALLOWED]` | le cœur ne connaît pas cet abonné |
| `MM status received with cause [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]`, la session reste `PS-ACTIVE-PENDING` | le DNN ou la tranche de la session n'est pas dans l'abonnement |
| `PDU Session Establishment Reject received [NETWORK_FAILURE]` | le SMF de ce DNN n'a pas d'UPF |
| `SM forwarding failure … cause[PAYLOAD_NOT_FORWARDED]` | l'AMF n'a trouvé aucun SMF pour cette tranche et ce DNN |
""",
    "The user plane": "Le plan utilisateur",
    """
The UPF is a router with three sides:

- **N3**, towards the gNBs: the packets of a phone travel inside **GTP-U** (UDP port 2152). Each direction of
  each session has a tunnel identifier (**TEID**); the outer addresses are those of the gNB and the UPF, the
  inner packet is the phone's;
- **N6**, towards the data network: plain IP, from and to the addresses of the pool;
- **N4**, towards its SMF: **PFCP** (UDP port 8805). The SMF first sets up an **association** with the UPF,
  kept alive by heartbeats, then for each PDU session a **Session Establishment** that tells the UPF the
  address of the phone and the rules to apply (what to detect, where to forward), and a **Session
  Modification** once the gNB's end of the tunnel is known.

In `/etc/open5gs/upf.yaml`:

```yaml
upf:
  pfcp:
    server:
      - address: 192.0.2.7           # N4: where its SMF reaches it
  gtpu:
    server:
      - address: 198.51.100.7        # N3: where the gNBs send the tunnels
  session:
    - subnet: 10.45.0.0/16           # the pool of the phones
      gateway: 10.45.0.1
      dnn: internet
```

The UPF hands the inner packets to the kernel through a TUN interface, **`ogstun`**. It does not create nor
configure it: `systemd-networkd` does, from two files of `/etc/systemd/network/`. `99-open5gs.netdev` creates
the interface; `99-open5gs.network` gives it the gateway address of each pool:

```ini
[Match]
Name=ogstun

[Network]
Address=10.45.0.1/16

[Link]
MTUBytes=1400
RequiredForOnline=false
```

```bash
systemctl restart systemd-networkd     # after a change of these files
systemctl restart open5gs-upfd
ip -br addr show ogstun                # UP, with its address
```

The interface is `DOWN`, without address, as long as no UPF has opened it. The shipped file also carries an
IPv6 address and the routes of the default pool, which are not needed.

Then the machine is an ordinary Linux router between `ogstun` and N6: it needs IP forwarding
(`sysctl -w net.ipv4.ip_forward=1`), and when the data network has no route back to the pool, a source NAT on
the N6 interface, in a table of your own:

```bash
nft add table ip upf_nat
nft 'add chain ip upf_nat postrouting { type nat hook postrouting priority 100 ; }'
nft add rule ip upf_nat postrouting ip saddr 10.45.0.0/16 oifname eth2 masquerade
```

The pool, the gateway and the DNN are also written in the SMF (`session:` of `smf.yaml`): the SMF chooses the
addresses, the UPF routes them, and both must describe the same pool.

To look at it, on the UPF's machine:

```bash
ss -lun                                              # 8805 and 2152 on the right addresses
grep -e associated -e IPv4 /var/log/open5gs/upf.log  # its SMF, then each session with the phone's address
tshark -i eth0 -f 'udp port 8805'                    # N4
tshark -i eth0 -f 'udp port 8805' -Y 'pfcp.msg_type == 50' -V    # a Session Establishment Request, decoded
tshark -i eth0 -f 'udp port 8805' -Y 'pfcp.msg_type == 50' -T fields -e pfcp.ue_ip_addr_ipv4 -e pfcp.apn_dnn
tshark -i eth1 -f 'udp port 2152'                    # N3: tshark decodes the inner packet too
tshark -i eth1 -f 'udp port 2152' -Y http.request -T fields -e ip.src -e gtp.teid -e http.request.uri
```

With `-T fields`, a field that exists twice in a packet (the outer and the inner `ip.src`) is printed as two
values separated by a comma: the outer one first.
""": """
L'UPF est un routeur à trois côtés :

- **N3**, vers les gNB : les paquets d'un téléphone voyagent dans **GTP-U** (port UDP 2152). Chaque sens de
  chaque session a un identifiant de tunnel (**TEID**) ; les adresses externes sont celles du gNB et de l'UPF, le
  paquet interne est celui du téléphone ;
- **N6**, vers le réseau de données : de l'IP simple, depuis et vers les adresses du pool ;
- **N4**, vers son SMF : **PFCP** (port UDP 8805). Le SMF établit d'abord une **association** avec l'UPF,
  entretenue par des messages *heartbeat*, puis pour chaque session PDU un **Session Establishment** qui dit à
  l'UPF l'adresse du téléphone et les règles à appliquer (quoi détecter, où transmettre), et un **Session
  Modification** une fois connue l'extrémité du tunnel du côté du gNB.

Dans `/etc/open5gs/upf.yaml` :

```yaml
upf:
  pfcp:
    server:
      - address: 192.0.2.7           # N4 : où son SMF le joint
  gtpu:
    server:
      - address: 198.51.100.7        # N3 : où les gNB envoient les tunnels
  session:
    - subnet: 10.45.0.0/16           # le pool des téléphones
      gateway: 10.45.0.1
      dnn: internet
```

L'UPF remet les paquets internes au noyau par une interface TUN, **`ogstun`**. Il ne la crée pas et ne la
configure pas : `systemd-networkd` le fait, à partir de deux fichiers de `/etc/systemd/network/`.
`99-open5gs.netdev` crée l'interface ; `99-open5gs.network` lui donne l'adresse de passerelle de chaque pool :

```ini
[Match]
Name=ogstun

[Network]
Address=10.45.0.1/16

[Link]
MTUBytes=1400
RequiredForOnline=false
```

```bash
systemctl restart systemd-networkd     # après une modification de ces fichiers
systemctl restart open5gs-upfd
ip -br addr show ogstun                # UP, avec son adresse
```

L'interface est `DOWN`, sans adresse, tant qu'aucun UPF ne l'a ouverte. Le fichier livré porte aussi une
adresse IPv6 et les routes du pool par défaut, qui ne sont pas nécessaires.

Ensuite la machine est un routeur Linux ordinaire entre `ogstun` et N6 : il lui faut le routage IP activé
(`sysctl -w net.ipv4.ip_forward=1`), et quand le réseau de données n'a pas de route de retour vers le pool, un NAT
source sur l'interface N6, dans une table à vous :

```bash
nft add table ip upf_nat
nft 'add chain ip upf_nat postrouting { type nat hook postrouting priority 100 ; }'
nft add rule ip upf_nat postrouting ip saddr 10.45.0.0/16 oifname eth2 masquerade
```

Le pool, la passerelle et le DNN sont aussi écrits dans le SMF (`session:` de `smf.yaml`) : le SMF choisit les
adresses, l'UPF les route, et les deux doivent décrire le même pool.

Pour l'observer, sur la machine de l'UPF :

```bash
ss -lun                                              # 8805 et 2152 sur les bonnes adresses
grep -e associated -e IPv4 /var/log/open5gs/upf.log  # son SMF, puis chaque session avec l'adresse du téléphone
tshark -i eth0 -f 'udp port 8805'                    # N4
tshark -i eth0 -f 'udp port 8805' -Y 'pfcp.msg_type == 50' -V    # un Session Establishment Request, décodé
tshark -i eth0 -f 'udp port 8805' -Y 'pfcp.msg_type == 50' -T fields -e pfcp.ue_ip_addr_ipv4 -e pfcp.apn_dnn
tshark -i eth1 -f 'udp port 2152'                    # N3 : tshark décode aussi le paquet interne
tshark -i eth1 -f 'udp port 2152' -Y http.request -T fields -e ip.src -e gtp.teid -e http.request.uri
```

Avec `-T fields`, un champ qui existe deux fois dans un paquet (le `ip.src` externe et l'interne) est affiché
comme deux valeurs séparées par une virgule : l'externe en premier.
""",
    "Slices": "Les tranches",
    """
A **slice** is a logical network inside the operator's network, with its own functions if the operator wants:
a slice for the public, one for a plant, one for connected objects. It is named by its S-NSSAI (SST, SD) and the
name
appears at every stage:

| Where | What it says |
|---|---|
| the gNB (`slices:`) | the slices this cell offers |
| the AMF (`plmn_support.s_nssai`) | the slices this AMF serves |
| the NSSF | which slices exist and who serves them |
| the subscriber (`slice:` of the document) | the slices this SIM may use, with their DNNs |
| the phone (`configured-nssai`, the `slice` of each session) | what it asks for |
| the SMF (`info:`) | the slices and DNNs this SMF takes |

The last line is how a session reaches the right SMF. Every function registers a **profile** in the NRF. When
a phone asks for a session, the AMF asks: *an SMF for this slice and this DNN?* The profile of an SMF tells
what it takes, from the `info` section of `smf.yaml`:

```yaml
smf:
  sbi:
    server:
      - address: 192.0.2.4            # where the other functions reach this SMF
        port: 7777
    client:
      scp:
        - uri: http://192.0.2.200:7777    # the SCP it sends its own requests to
  pfcp:
    server:
      - address: 198.51.100.4         # N4, its side
    client:
      upf:
        - address: 198.51.100.7       # N4, its UPF
  session:
    - subnet: 10.46.0.0/16
      gateway: 10.46.0.1
      dnn: robots
  dns:
    - 9.9.9.9
  mtu: 1400
  info:
    - s_nssai:
        - sst: 1
          sd: 000002
          dnn:
            - robots
```

**An SMF without `info` registers a profile that names no slice**: it is a candidate for every session of the
network, those of the other slices included, and which candidate gets a session is no longer the operator's
choice. An SMF meant for one slice always says so. In the Open5GS files, an SD is written as six hexadecimal
digits without quotes (`sd: 000002`).

The log of an SMF tells what it does: `NF registered` (its profile is in the NRF),
`Retry association with peer failed [198.51.100.7]:8805` (its UPF does not answer on N4), and for each session
it creates a line `UE SUPI[imsi-…] DNN[robots] IPv4[10.46.0.2]`.

With an SCP, a function needs to reach one address only: it sends every request to the SCP, which asks the NRF
and forwards. That is why `smf.yaml` names the SCP and not the NRF. The functions that call the SMF back (the
AMF, the PCF) reach it on the address of its `sbi.server`, which must therefore be an address they can route
to, not a loopback one, when the SMF is on a machine of its own.

The other sections of the file (`gtpc`, `gtpu`, `metrics`, `freeDiameter`) are for 4G or for statistics and
can stay as they are.
""": """
Une **tranche** est un réseau logique à l'intérieur du réseau de l'opérateur, avec ses propres fonctions si
l'opérateur le veut : une tranche pour le grand public, une pour une usine, une pour des objets connectés. Elle est
nommée par son S-NSSAI (SST, SD) et ce nom apparaît à chaque étape :

| Où | Ce que cela dit |
|---|---|
| le gNB (`slices:`) | les tranches que cette cellule propose |
| l'AMF (`plmn_support.s_nssai`) | les tranches que cet AMF dessert |
| le NSSF | quelles tranches existent et qui les dessert |
| l'abonné (`slice:` du document) | les tranches que cette SIM peut utiliser, avec leurs DNN |
| le téléphone (`configured-nssai`, le `slice` de chaque session) | ce qu'il demande |
| le SMF (`info:`) | les tranches et les DNN que ce SMF prend |

La dernière ligne est ce qui mène une session au bon SMF. Chaque fonction enregistre un **profil** dans le NRF.
Quand un téléphone demande une session, l'AMF demande : *un SMF pour cette tranche et ce DNN ?* Le profil d'un SMF
dit ce qu'il prend, d'après la section `info` de `smf.yaml` :

```yaml
smf:
  sbi:
    server:
      - address: 192.0.2.4            # où les autres fonctions joignent ce SMF
        port: 7777
    client:
      scp:
        - uri: http://192.0.2.200:7777    # le SCP auquel il envoie ses propres requêtes
  pfcp:
    server:
      - address: 198.51.100.4         # N4, son côté
    client:
      upf:
        - address: 198.51.100.7       # N4, son UPF
  session:
    - subnet: 10.46.0.0/16
      gateway: 10.46.0.1
      dnn: robots
  dns:
    - 9.9.9.9
  mtu: 1400
  info:
    - s_nssai:
        - sst: 1
          sd: 000002
          dnn:
            - robots
```

**Un SMF sans `info` enregistre un profil qui ne nomme aucune tranche** : il est candidat pour toutes les sessions
du réseau, celles des autres tranches comprises, et le candidat qui obtient une session n'est plus le choix de
l'opérateur. Un SMF destiné à une seule tranche le dit toujours. Dans les fichiers d'Open5GS, un SD s'écrit en six
chiffres hexadécimaux sans guillemets (`sd: 000002`).

Le fichier journal d'un SMF dit ce qu'il fait : `NF registered` (son profil est dans le NRF),
`Retry association with peer failed [198.51.100.7]:8805` (son UPF ne répond pas sur N4), et pour chaque session
qu'il crée une ligne `UE SUPI[imsi-…] DNN[robots] IPv4[10.46.0.2]`.

Avec un SCP, une fonction n'a besoin de joindre qu'une seule adresse : elle envoie chaque requête au SCP, qui
interroge le NRF et transmet. C'est pourquoi `smf.yaml` nomme le SCP et non le NRF. Les fonctions qui rappellent le
SMF (l'AMF, le PCF) le joignent à l'adresse de son `sbi.server`, qui doit donc être une adresse vers laquelle
elles savent router, et non une adresse de bouclage, quand le SMF est sur une machine à lui.

Les autres sections du fichier (`gtpc`, `gtpu`, `metrics`, `freeDiameter`) servent à la 4G ou aux statistiques et
peuvent rester telles quelles.
""",
    "Hiding the identity of the subscriber": "Cacher l'identité de l'abonné",
    """
In 2G, 3G and 4G a phone sends its IMSI in clear the first time it registers: anybody listening to the radio
(an *IMSI catcher*) learns who is there. 5G closes this: the phone sends a **SUCI**, its identity ciphered
with a **public key of the home network**. Only the UDM, which holds the private key, can read it.

```
suci-0-999-70-0000-1-1-<ciphered subscriber number>
       |____|  |   | |
        PLMN   |   | +-- the identifier of the home network key that was used
               |   +---- the protection scheme: 0 none, 1 profile A, 2 profile B
               +-------- the routing indicator
```

The PLMN stays readable (the visited network must know where to send the request); the subscriber number
(MSIN) does not. With scheme `0` (*null scheme*) nothing is ciphered and the SUCI is the IMSI in another
notation: `suci-0-999-70-0000-0-0-0000000001`.

- **Profile A** uses the curve X25519, **profile B** the curve secp256r1. The phone draws a fresh key pair for
  every SUCI, so two SUCIs of the same SIM look unrelated.
- The operator may have several keys; each has an identifier, stored on the SIM with the public key.

In the phone's file:

```yaml
protectionScheme: 1                  # 0: null scheme, 1: profile A, 2: profile B
homeNetworkPublicKey: '5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650'
homeNetworkPublicKeyId: 1
routingIndicator: '0000'
```

A phone that ciphers with a key the UDM does not hold under that identifier cannot be identified: its
registration is refused, as for an unknown subscriber (`FIVEG_SERVICES_NOT_ALLOWED`).

The SUCI is in the Registration Request, which a capture of the simulated radio shows on the phone's machine:

```bash
tshark -i eth0 -f 'udp port 4997' -Y nas-5gs -V | grep -A7 'Type of identity: SUCI'
```

With the null scheme the lines `Protection scheme Id: NULL scheme (0)` and `MSIN:` give the subscriber number
to whoever listens; with profile A they are `Protection scheme Id: ECIES scheme profile A (1)`, the identifier
of the key and a `Scheme output` that changes at every registration.
""": """
En 2G, 3G et 4G un téléphone envoie son IMSI en clair la première fois qu'il s'enregistre : quiconque écoute la
radio (un *IMSI catcher*) apprend qui est là. La 5G ferme cette porte : le téléphone envoie un **SUCI**, son
identité chiffrée avec une **clé publique du réseau d'origine**. Seul l'UDM, qui détient la clé privée, peut la
lire.

```
suci-0-999-70-0000-1-1-<numéro d'abonné chiffré>
       |____|  |   | |
        PLMN   |   | +-- l'identifiant de la clé du réseau d'origine qui a servi
               |   +---- le schéma de protection : 0 aucun, 1 profil A, 2 profil B
               +-------- l'indicateur de routage
```

Le PLMN reste lisible (le réseau visité doit savoir où envoyer la requête) ; le numéro d'abonné (MSIN) ne l'est
pas. Avec le schéma `0` (*null scheme*) rien n'est chiffré et le SUCI est l'IMSI dans une autre notation :
`suci-0-999-70-0000-0-0-0000000001`.

- Le **profil A** utilise la courbe X25519, le **profil B** la courbe secp256r1. Le téléphone tire une nouvelle
  paire de clés pour chaque SUCI, si bien que deux SUCI de la même SIM semblent sans rapport.
- L'opérateur peut avoir plusieurs clés ; chacune a un identifiant, stocké sur la SIM avec la clé publique.

Dans le fichier du téléphone :

```yaml
protectionScheme: 1                  # 0 : schéma nul, 1 : profil A, 2 : profil B
homeNetworkPublicKey: '5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650'
homeNetworkPublicKeyId: 1
routingIndicator: '0000'
```

Un téléphone qui chiffre avec une clé que l'UDM ne détient pas sous cet identifiant ne peut pas être identifié :
son enregistrement est refusé, comme pour un abonné inconnu (`FIVEG_SERVICES_NOT_ALLOWED`).

Le SUCI est dans le Registration Request, qu'une capture de la radio simulée montre sur la machine du téléphone :

```bash
tshark -i eth0 -f 'udp port 4997' -Y nas-5gs -V | grep -A7 'Type of identity: SUCI'
```

Avec le schéma nul les lignes `Protection scheme Id: NULL scheme (0)` et `MSIN:` donnent le numéro d'abonné à
qui écoute ; avec le profil A ce sont `Protection scheme Id: ECIES scheme profile A (1)`, l'identifiant de la clé
et un `Scheme output` qui change à chaque enregistrement.
""",
    "Finding what is wrong": "Trouver ce qui ne va pas",
    """
A phone that "does not work" stops at one of four stages. Find the first one that fails, and look there only:
everything after it fails as a consequence.

| Stage | How to check | Where the cause shows |
|---|---|---|
| 1. the gNB is accepted by the AMF | `nr-cli <gnb> -e amf-list`, then `-e 'amf-info <id>'`: `state: CONNECTED` | `journalctl -u ueransim-gnb`, `nr-cli <gnb> -e info` |
| 2. the phone is registered | `nr-cli <ue> -e status`: `MM-REGISTERED` | `journalctl -u ueransim-ue` |
| 3. the session is active | `nr-cli <ue> -e ps-list`: `PS-ACTIVE` and an address | `journalctl -u ueransim-ue` |
| 4. packets go through | `ping -I uesimtun0 <gateway of the pool>` | `nr-cli <gnb> -e info`, the routes of the gNB's machine |

Typical causes, stage by stage (the messages are in sections @@ref:n2@@ and @@ref:registration@@):

1. the gNB cannot reach the AMF (a wrong address), or the AMF refuses its NG Setup: a PLMN or a tracking area
   it does not serve, no slice in common;
2. the phone finds no cell of its PLMN, the core does not know its IMSI, or the keys differ (K, an OP taken
   for an OPc);
3. the DNN or the slice of the session is not what the subscription allows;
4. the session is there but the tunnel is not: the N3 address the gNB announces (`gtpIp`, shown as `gtp-ip` by
   `-e info`) is not one the UPF can reach, or the gNB cannot reach the UPF. The session is `PS-ACTIVE`, with an
   address, and nothing comes back.

After each fix, restart what you fixed (a gNB after a change of its file or a restart of its AMF, a phone after
a change of its file or a refusal) and check the stage again before going to the next. A phone that was
registered finds its cell again by itself when the gNB restarts.
""": """
Un téléphone qui « ne marche pas » s'arrête à l'une de quatre étapes. Trouvez la première qui échoue, et ne
regardez que là : tout ce qui vient après échoue par voie de conséquence.

| Étape | Comment vérifier | Où la cause se voit |
|---|---|---|
| 1. le gNB est accepté par l'AMF | `nr-cli <gnb> -e amf-list`, puis `-e 'amf-info <id>'` : `state: CONNECTED` | `journalctl -u ueransim-gnb`, `nr-cli <gnb> -e info` |
| 2. le téléphone est enregistré | `nr-cli <ue> -e status` : `MM-REGISTERED` | `journalctl -u ueransim-ue` |
| 3. la session est active | `nr-cli <ue> -e ps-list` : `PS-ACTIVE` et une adresse | `journalctl -u ueransim-ue` |
| 4. les paquets passent | `ping -I uesimtun0 <passerelle du pool>` | `nr-cli <gnb> -e info`, les routes de la machine du gNB |

Causes typiques, étape par étape (les messages sont dans les sections @@ref:n2@@ et @@ref:registration@@) :

1. le gNB ne peut pas joindre l'AMF (une mauvaise adresse), ou l'AMF refuse son NG Setup : un PLMN ou une zone de
   suivi qu'il ne dessert pas, aucune tranche en commun ;
2. le téléphone ne trouve aucune cellule de son PLMN, le cœur ne connaît pas son IMSI, ou les clés diffèrent (K, un
   OP pris pour un OPc) ;
3. le DNN ou la tranche de la session n'est pas ce que l'abonnement permet ;
4. la session est là mais pas le tunnel : l'adresse N3 que le gNB annonce (`gtpIp`, affichée comme `gtp-ip` par
   `-e info`) n'est pas une adresse que l'UPF peut joindre, ou le gNB ne peut pas joindre l'UPF. La session est
   `PS-ACTIVE`, avec une adresse, et rien ne revient.

Après chaque correction, redémarrez ce que vous avez corrigé (un gNB après une modification de son fichier ou un
redémarrage de son AMF, un téléphone après une modification de son fichier ou un refus) et vérifiez de nouveau
l'étape avant de passer à la suivante. Un téléphone qui était enregistré retrouve sa cellule de lui-même quand le
gNB redémarre.
""",
    "Part 1: solution (the SIM cards in the database of db1)": "Partie 1 : solution (les cartes SIM dans la base de données de db1)",
    "Part 2: solution (the AMF of amf2, the gNB of gnb2, the form)": "Partie 2 : solution (l'AMF de amf2, le gNB de gnb2, le formulaire)",
    "Part 3: solution (the UE of ue3, its two sessions and routes, the form)": "Partie 3 : solution (l'UE de ue3, ses deux sessions et ses routes, le formulaire)",
    "Part 4: solution (the UPF of upf4, ogstun, the source NAT, the form)": "Partie 4 : solution (l'UPF de upf4, ogstun, le NAT source, le formulaire)",
    "Part 5: solution (the SMF of smf5 and the UPF of upf5)": "Partie 5 : solution (le SMF de smf5 et l'UPF de upf5)",
    "Part 6: solution (the three faults of gnb6 and ue6 repaired)": "Partie 6 : solution (les trois pannes de gnb6 et ue6 réparées)",
    "Bonus: solution (the concealed identity of ue7)": "Bonus : solution (l'identité dissimulée de ue7)",
    "Reference solution: the six parts and the bonus, forms filled.": "Solution de référence : les six parties et le bonus, formulaires remplis.",
    "How the lab works": "Fonctionnement du TP",
    """
This lab is a 5G standalone network cut into **seven independent pieces**: six parts and a bonus, to do in any
order. Each piece has its own machines, its own operator and its own values, given in its question. The rest of
each network (the other functions of the core, cells, test phones, data networks) runs on machines you cannot
open, already configured: you see them as an operator sees a partner, through what they send you.

| Question | You work on | What you build |
|---|---|---|
| I (part 1) | `db1` | the subscribers of an operator |
| II (part 2) | `amf2`, `gnb2` | an AMF and its first cell (N2) |
| III (part 3) | `ue3` | a phone with two PDU sessions |
| IV (part 4) | `upf4` | a UPF between N4, N3 and N6 |
| V (part 5) | `smf5`, `upf5` | the SMF and the UPF of a second slice |
| VI (part 6) | `gnb6`, `ue6` | a cell and a phone to repair |
| VII (bonus) | `ue7` | a phone that hides its identity |

The digit at the end of a machine's name is its part.

**Every machine starts with the files its packages install** (the PLMN `999/70` and the loopback addresses of
Open5GS, the sample files of UERANSIM) and nothing running. Two exceptions: the database of `db1` runs, and the
two machines of part 6 are configured and started, wrongly.

**Three habits for the whole lab** (section @@ref:tools@@):

- a daemon reads its file when it starts: `systemctl restart <unit>` after each change;
- a simulated gNB or phone tries once: restart it after you repaired what stopped it, the gNB before the phone;
- read the journal or the log of what you just started before going further.

**The evaluation** switches the hidden test phones on, looks at what they get, and reads the state of your
machines. What counts is what works when it runs, not the commands you typed. Run it as often as you like: each
line of its table is one thing that works or not.
""": """
Ce TP est un réseau 5G autonome découpé en **sept morceaux indépendants** : six parties et un bonus, à faire dans
n'importe quel ordre. Chaque morceau a ses propres machines, son propre opérateur et ses propres valeurs, données
dans sa question. Le reste de chaque réseau (les autres fonctions du cœur, des cellules, des téléphones de test,
des réseaux de données) tourne sur des machines que vous ne pouvez pas ouvrir, déjà configurées : vous les voyez
comme un opérateur voit un partenaire, par ce qu'elles vous envoient.

| Question | Vous travaillez sur | Ce que vous construisez |
|---|---|---|
| I (partie 1) | `db1` | les abonnés d'un opérateur |
| II (partie 2) | `amf2`, `gnb2` | un AMF et sa première cellule (N2) |
| III (partie 3) | `ue3` | un téléphone avec deux sessions PDU |
| IV (partie 4) | `upf4` | un UPF entre N4, N3 et N6 |
| V (partie 5) | `smf5`, `upf5` | le SMF et l'UPF d'une seconde tranche |
| VI (partie 6) | `gnb6`, `ue6` | une cellule et un téléphone à réparer |
| VII (bonus) | `ue7` | un téléphone qui cache son identité |

Le chiffre à la fin du nom d'une machine est sa partie.

**Chaque machine démarre avec les fichiers que ses paquets installent** (le PLMN `999/70` et les adresses de
bouclage d'Open5GS, les fichiers d'exemple d'UERANSIM) et rien en marche. Deux exceptions : la base de données de
`db1` tourne, et les deux machines de la partie 6 sont configurées et démarrées, mais mal.

**Trois habitudes pour tout le TP** (section @@ref:tools@@) :

- un démon lit son fichier à son démarrage : `systemctl restart <unité>` après chaque modification ;
- un gNB ou un téléphone simulé essaie une seule fois : redémarrez-le après avoir réparé ce qui l'arrêtait, le gNB
  avant le téléphone ;
- lisez le journal ou le fichier journal de ce que vous venez de démarrer avant d'aller plus loin.

**L'évaluation** allume les téléphones de test cachés, regarde ce qu'ils obtiennent, et lit l'état de vos
machines. Ce qui compte est ce qui fonctionne quand elle s'exécute, pas les commandes que vous avez tapées.
Lancez-la aussi souvent que vous voulez : chaque ligne de son tableau est une chose qui fonctionne ou non.
""",
    """
**Instructor's notes.** Seven hidden machines carry what the students do not build: `core1` and `ran1`
(part 1: a whole core whose UDR and PCF read the database of `db1`, a cell, the five test phones and their
bench), `cell2` (part 2: the colleague's cell), `core` and `ran` (parts 3, 4, 6 and the bonus: a whole core
with a second SMF for the DNN of part 4, the data networks, two cells, the phones of part 4), `core5` and `ran5`
(part 5: a core with the first slice, two cells, one phone per slice). The phones the evaluation attaches run
`/usr/local/sbin/sre-5g-probe` on the `ran` machines.

States: `solve_part1` … `solve_part6` and `solve_bonus_suci` do one piece each (and fill its form); `final`
does everything ({total} points and {bonus} of bonus). Nothing needs a wait: an evaluation right after a state
gives the points.
""": """
**Notes pour l'enseignant.** Sept machines cachées portent ce que les étudiants ne construisent pas : `core1` et
`ran1` (partie 1 : un cœur entier dont l'UDR et le PCF lisent la base de données de `db1`, une cellule, les cinq
téléphones de test et leur banc de test), `cell2` (partie 2 : la cellule du collègue), `core` et `ran` (parties 3,
4, 6 et le bonus : un cœur entier avec un second SMF pour le DNN de la partie 4, les réseaux de données, deux
cellules, les téléphones de la partie 4), `core5` et `ran5` (partie 5 : un cœur avec la première tranche, deux
cellules, un téléphone par tranche). Les téléphones que l'évaluation enregistre tournent avec
`/usr/local/sbin/sre-5g-probe` sur les machines `ran`.

États : `solve_part1` … `solve_part6` et `solve_bonus_suci` font un morceau chacun (et remplissent son
formulaire) ; `final` fait tout ({total} points et {bonus} de bonus). Rien ne demande d'attendre : une évaluation
juste après un état donne les points.
""",
    "Part 1 — Subscribers": "Partie 1 — Les abonnés",
    "Subscribers: three new SIM cards, one stolen": "Abonnés : trois nouvelles cartes SIM, une volée",
    """
The operator **{mcc}/{mnc}** keeps its subscribers in the MongoDB database of **`db1`** (database `open5gs`,
already running). Its core and its cell are on machines you cannot open; they read this database each time a
phone registers. Work on `db1`, with `open5gs-dbctl` and `mongosh` (section @@ref:subscribers@@).

**1. Three new SIM cards.** Create their subscribers:

| SIM | IMSI | K | Operator key | Subscription |
|---|---|---|---|---|
| 1 | `{imsi1}` | `{k1}` | OPc `{opc1}` | DNN `{dnn_a}`, slice SST 1 without SD |
| 2 | `{imsi2}` | `{k2}` | OPc `{opc2}` | DNN `{dnn_a}`, slice SST 1 without SD; always the address `{static}`; at most {down} Mbit/s down and {up} Mbit/s up (AMBR) |
| 3 | `{imsi3}` | `{k3}` | **OP** `{op3}` | DNN `{dnn_b}`, slice SST 1 with SD `{sd}` |

The supplier of SIM 3 gave the operator's key **OP**, not an OPc.

**2. A stolen SIM.** The SIM `{stolen}` was reported stolen: it must no longer be able to register. The
subscribers that were already in the database must keep working.

**Testing.** The operator has test phones holding these SIM cards. From `db1`:

```bash
curl {bench}/          # the list of the phones
curl {bench}/sim1      # switches the phone of SIM 1 on, tells what it got, switches it off
curl {bench}/all
```

The phones are `sim1`, `sim2`, `sim3`, `stolen` and `other` (a subscriber who was there before you).
""": """
L'opérateur **{mcc}/{mnc}** garde ses abonnés dans la base de données MongoDB de **`db1`** (base `open5gs`,
déjà en marche). Son cœur et sa cellule sont sur des machines que vous ne pouvez pas ouvrir ; ils lisent cette base
chaque fois qu'un téléphone s'enregistre. Travaillez sur `db1`, avec `open5gs-dbctl` et `mongosh` (section
@@ref:subscribers@@).

**1. Trois nouvelles cartes SIM.** Créez leurs abonnés :

| SIM | IMSI | K | Clé de l'opérateur | Abonnement |
|---|---|---|---|---|
| 1 | `{imsi1}` | `{k1}` | OPc `{opc1}` | DNN `{dnn_a}`, tranche SST 1 sans SD |
| 2 | `{imsi2}` | `{k2}` | OPc `{opc2}` | DNN `{dnn_a}`, tranche SST 1 sans SD ; toujours l'adresse `{static}` ; au plus {down} Mbit/s descendant et {up} Mbit/s montant (AMBR) |
| 3 | `{imsi3}` | `{k3}` | **OP** `{op3}` | DNN `{dnn_b}`, tranche SST 1 avec le SD `{sd}` |

Le fournisseur de la SIM 3 a donné la clé de l'opérateur **OP**, et non un OPc.

**2. Une SIM volée.** La SIM `{stolen}` a été déclarée volée : elle ne doit plus pouvoir s'enregistrer. Les
abonnés qui étaient déjà dans la base doivent continuer à fonctionner.

**Pour tester.** L'opérateur a des téléphones de test qui portent ces cartes SIM. Depuis `db1` :

```bash
curl {bench}/          # la liste des téléphones
curl {bench}/sim1      # allume le téléphone de la SIM 1, dit ce qu'il a obtenu, l'éteint
curl {bench}/all
```

Les téléphones sont `sim1`, `sim2`, `sim3`, `stolen` et `other` (un abonné qui était là avant vous).
""",
    """
**Hint 1.** Section @@ref:subscribers@@ lists the commands of `open5gs-dbctl` (`open5gs-dbctl help` too): one
creates a subscriber with a DNN, another with a DNN and a slice, and one command each sets a static address,
the rates, or removes a subscriber. No command takes an OP: that is what `mongosh` is for. Use the test phones
after each step.
""": """
**Indice 1.** La section @@ref:subscribers@@ liste les commandes de `open5gs-dbctl` (`open5gs-dbctl help` aussi) :
l'une crée un abonné avec un DNN, une autre avec un DNN et une tranche, et il y a une commande pour donner une
adresse fixe, une pour régler les débits, une pour supprimer un abonné. Aucune commande ne prend un OP : c'est à
cela que sert `mongosh`. Utilisez les téléphones de test après chaque étape.
""",
    """
**Hint 2.** What a test phone answers tells where it stops:

- `registration: refused (FIVEG_SERVICES_NOT_ALLOWED)`: no document has this IMSI (`open5gs-dbctl
  showfiltered`). It is the right answer for the stolen SIM once it is removed.
- `registration: refused (Authentication Reject)`, with `AUTN validation MAC mismatch`: the document is there,
  but K or the operator key differs from the SIM. For SIM 3: `security.op` must hold the OP **and**
  `security.opc` must be `null` (the command below shows both).
- `registration: accepted`, a session `not active` and `the phone says: MM status received with cause
  [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]`: the DNN or the slice of the document is not what the phone asks for
  (the line shows what it asked; `open5gs-dbctl showpretty` shows the document). SIM 3 created without its SD
  ends here.
- `registration: no answer`: the document has no slice the phone asks for at all (an SD given to SIM 1 or 2).
- a session with another address or other rates than asked: `static_ip` and `ambr_speed` were not run, or with
  the wrong unit (`2` is Mbit/s; the phone shows kbit/s).

The core reads the database at each registration: nothing to restart. The keys of SIM 3 as the database
holds them:

```bash
mongosh --quiet open5gs --eval 'db.subscribers.find({{imsi: "{imsi3}"}}, {{security: 1}})'
```
""": """
**Indice 2.** Ce que répond un téléphone de test dit où il s'arrête :

- `registration: refused (FIVEG_SERVICES_NOT_ALLOWED)` : aucun document n'a cet IMSI (`open5gs-dbctl
  showfiltered`). C'est la bonne réponse pour la SIM volée une fois qu'elle est supprimée.
- `registration: refused (Authentication Reject)`, avec `AUTN validation MAC mismatch` : le document est là,
  mais K ou la clé de l'opérateur diffère de la SIM. Pour la SIM 3 : `security.op` doit contenir l'OP **et**
  `security.opc` doit être `null` (la commande ci-dessous montre les deux).
- `registration: accepted`, une session `not active` et `the phone says: MM status received with cause
  [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]` : le DNN ou la tranche du document n'est pas ce que demande le téléphone
  (la ligne montre ce qu'il a demandé ; `open5gs-dbctl showpretty` montre le document). La SIM 3 créée sans son SD
  finit ici.
- `registration: no answer` : le document n'a aucune des tranches que demande le téléphone (un SD donné à la SIM 1
  ou 2).
- une session avec une autre adresse ou d'autres débits que ceux demandés : `static_ip` et `ambr_speed` n'ont pas
  été lancés, ou avec la mauvaise unité (`2` est Mbit/s ; le téléphone affiche des kbit/s).

Le cœur lit la base à chaque enregistrement : rien à redémarrer. Les clés de la SIM 3 telles que la base les
contient :

```bash
mongosh --quiet open5gs --eval 'db.subscribers.find({{imsi: "{imsi3}"}}, {{security: 1}})'
```
""",
    """
**Hint 3.** On `db1` (SIM 3 is first created with its OP in the place of the OPc, then corrected):

```bash
{commands}
```
""": """
**Indice 3.** Sur `db1` (la SIM 3 est d'abord créée avec son OP à la place de l'OPc, puis corrigée) :

```bash
{commands}
```
""",
    """
**Solution.** On `db1`:

```bash
{commands}
```

`add_ue_with_apn` and `add_ue_with_slice` write a whole document (one slice, one session); `static_ip` adds
`ue.ipv4` to that session and `ambr_speed` sets the rates (unit `2` = Mbit/s). The script has no command for an
OP: SIM 3 is created with the OP in the field `opc`, then `mongosh` moves it to `security.op` and sets
`security.opc` to `null`; computing the OPc from OP and K and storing it works as well. Check with
`curl {bench}/all`: `sim1`, `sim2` (address `{static}`, {down_k} and {up_k} kbit/s) and `sim3` (slice SD `{sd}`)
have a session, `stolen` is refused with `FIVEG_SERVICES_NOT_ALLOWED`, `other` still has its session.
""": """
**Solution.** Sur `db1` :

```bash
{commands}
```

`add_ue_with_apn` et `add_ue_with_slice` écrivent un document entier (une tranche, une session) ; `static_ip`
ajoute `ue.ipv4` à cette session et `ambr_speed` règle les débits (unité `2` = Mbit/s). Le script n'a pas de
commande pour un OP : la SIM 3 est créée avec l'OP dans le champ `opc`, puis `mongosh` le déplace dans
`security.op` et met `security.opc` à `null` ; calculer l'OPc à partir de OP et de K et le stocker marche aussi.
Vérifiez avec `curl {bench}/all` : `sim1`, `sim2` (adresse `{static}`, {down_k} et {up_k} kbit/s) et `sim3`
(tranche SD `{sd}`) ont une session, `stolen` est refusé avec `FIVEG_SERVICES_NOT_ALLOWED`, `other` a toujours sa
session.
""",
    "SIM 1 registers and gets a session on its DNN": "la SIM 1 s'enregistre et obtient une session sur son DNN",
    "SIM 2 gets its static address": "la SIM 2 obtient son adresse fixe",
    "the session of SIM 2 has its maximum bit rates": "la session de la SIM 2 a ses débits maximaux",
    "SIM 3 registers with its OP and gets a session in its slice": "la SIM 3 s'enregistre avec son OP et obtient une session dans sa tranche",
    "the stolen SIM is refused, the earlier subscriber still served": "la SIM volée est refusée, l'abonné d'avant toujours servi",
    "Part 2 — N2: an AMF and its cells": "Partie 2 — N2 : un AMF et ses cellules",
    "N2: an AMF and its first cell": "N2 : un AMF et sa première cellule",
    """
The operator **{mcc}/{mnc}** opens a new site. On **`amf2`** you run its AMF, on **`gnb2`** its first cell. A
second cell, run by a colleague on a machine you cannot open, is already configured and tries to reach your
AMF every few seconds.

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| N2 address of the AMF | `{amf}` (`amf2`, `eth0`) |
| Name of the AMF | `{name}` |
| Tracking area of your cell | `{tac}` |
| Tracking area of the colleague's cell | `{tac_b}` |
| Your cell | NCI `{nci}` with `idLength: 32`; its radio, N2 and N3 address is `{gnb}` (`gnb2`, `eth0`) |
| Slice | SST 1 without SD, as in the shipped files |

**1. The AMF** (`amf2`: `/etc/open5gs/amf.yaml`, unit `open5gs-amfd`). It listens for the gNBs on its N2
address, serves this PLMN and **both** tracking areas, and announces its name. Start it.

This AMF is alone: the rest of a core is not needed to accept a gNB. Its log repeats every ten seconds that it
cannot reach `127.0.0.200` (the SCP of a whole core): ignore these lines.

**2. Your cell** (`gnb2`: `/etc/ueransim/gnb.yaml`, unit `ueransim-gnb`): its PLMN, cell identity, tracking
area, its three addresses and the address of the AMF. Start it: its NG Setup must be accepted.

**3. The colleague's cell** needs nothing from you but an AMF that accepts it. Find its **gNB id**: it is in
the NG Setup Request it sends you.
""": """
L'opérateur **{mcc}/{mnc}** ouvre un nouveau site. Sur **`amf2`** vous faites tourner son AMF, sur **`gnb2`** sa
première cellule. Une seconde cellule, tenue par un collègue sur une machine que vous ne pouvez pas ouvrir, est
déjà configurée et essaie de joindre votre AMF toutes les quelques secondes.

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| Adresse N2 de l'AMF | `{amf}` (`amf2`, `eth0`) |
| Nom de l'AMF | `{name}` |
| Zone de suivi de votre cellule | `{tac}` |
| Zone de suivi de la cellule du collègue | `{tac_b}` |
| Votre cellule | NCI `{nci}` avec `idLength: 32` ; son adresse radio, N2 et N3 est `{gnb}` (`gnb2`, `eth0`) |
| Tranche | SST 1 sans SD, comme dans les fichiers livrés |

**1. L'AMF** (`amf2` : `/etc/open5gs/amf.yaml`, unité `open5gs-amfd`). Il écoute les gNB sur son adresse N2,
dessert ce PLMN et les **deux** zones de suivi, et annonce son nom. Démarrez-le.

Cet AMF est seul : le reste d'un cœur n'est pas nécessaire pour accepter un gNB. Son fichier journal répète toutes
les dix secondes qu'il ne peut pas joindre `127.0.0.200` (le SCP d'un cœur entier) : ignorez ces lignes.

**2. Votre cellule** (`gnb2` : `/etc/ueransim/gnb.yaml`, unité `ueransim-gnb`) : son PLMN, son identité de
cellule, sa zone de suivi, ses trois adresses et l'adresse de l'AMF. Démarrez-la : son NG Setup doit être accepté.

**3. La cellule du collègue** n'attend rien d'autre de vous qu'un AMF qui l'accepte. Trouvez son **gNB id** : il
est dans le NG Setup Request qu'elle vous envoie.
""",
    """
**Hint 1.** Section @@ref:n2@@ shows both files with the keys to change, and section @@ref:tools@@ how to
start and question the two programs. In `amf.yaml` the PLMN is written three times (`guami`, `tai`,
`plmn_support`), and `tac` takes a list.
""": """
**Indice 1.** La section @@ref:n2@@ montre les deux fichiers avec les clés à changer, et la section
@@ref:tools@@ comment démarrer et interroger les deux programmes. Dans `amf.yaml` le PLMN est écrit trois fois
(`guami`, `tai`, `plmn_support`), et `tac` accepte une liste.
""",
    """
**Hint 2.** Check each side after its restart:

- `amf2`: `grep ngap_server /var/log/open5gs/amf.log` must show your N2 address, and `cat /proc/net/sctp/eps`
  a line with port `38412` and that address. `[127.0.0.5]:38412` means the file still has the shipped address.
- `gnb2`: `journalctl -u ueransim-gnb -n 20`. `NG Setup procedure is successful` is the goal.
  `SCTP could not connect: Connection refused`: nothing listens at the address of `amfConfigs` (the AMF is
  not started, or listens elsewhere). `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN`: the AMF
  does not serve this PLMN **or this tracking area** (it answers the same cause for both).
- The AMF's log says more than the cause it sends: `grep -A1 'NG-Setup failure' /var/log/open5gs/amf.log`
  gives `globalGNB_ID PLMN-ID is foreign` or `Cannot find Served TAI. Check 'amf.tai' configuration`.
- A gNB tries once: `systemctl restart ueransim-gnb` after each change, and after each restart of the AMF. To
  know whether it has its AMF, `nr-cli --dump` gives the name of the node, `nr-cli <name> -e amf-list` the id of
  its AMF and `-e 'amf-info <id>'` must say `state: CONNECTED` (`WAITING_NG_SETUP`: refused or not reached).
  `-e status` is not reliable for that: its `is-ngap-up` stays `true` when the AMF goes away.
- The colleague's cell: `curl -s http://127.0.0.5:9090/gnb-info` on `amf2` lists the gNBs the AMF accepted. If
  yours is there alone, the second tracking area is missing.
""": """
**Indice 2.** Vérifiez chaque côté après son redémarrage :

- `amf2` : `grep ngap_server /var/log/open5gs/amf.log` doit montrer votre adresse N2, et `cat /proc/net/sctp/eps`
  une ligne avec le port `38412` et cette adresse. `[127.0.0.5]:38412` signifie que le fichier a encore l'adresse
  livrée.
- `gnb2` : `journalctl -u ueransim-gnb -n 20`. `NG Setup procedure is successful` est le but.
  `SCTP could not connect: Connection refused` : rien n'écoute à l'adresse de `amfConfigs` (l'AMF n'est pas
  démarré, ou écoute ailleurs). `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN` : l'AMF
  ne dessert pas ce PLMN **ou cette zone de suivi** (il répond la même cause pour les deux).
- Le fichier journal de l'AMF en dit plus que la cause qu'il envoie :
  `grep -A1 'NG-Setup failure' /var/log/open5gs/amf.log` donne `globalGNB_ID PLMN-ID is foreign` ou
  `Cannot find Served TAI. Check 'amf.tai' configuration`.
- Un gNB essaie une seule fois : `systemctl restart ueransim-gnb` après chaque modification, et après chaque
  redémarrage de l'AMF. Pour savoir s'il a son AMF, `nr-cli --dump` donne le nom du nœud, `nr-cli <nom> -e amf-list`
  l'id de son AMF et `-e 'amf-info <id>'` doit dire `state: CONNECTED` (`WAITING_NG_SETUP` : refusé ou non joint).
  `-e status` n'est pas fiable pour cela : son `is-ngap-up` reste à `true` quand l'AMF s'en va.
- La cellule du collègue : `curl -s http://127.0.0.5:9090/gnb-info` sur `amf2` liste les gNB que l'AMF a acceptés.
  Si le vôtre y est seul, la seconde zone de suivi manque.
""",
    """
**Hint 3.** On `amf2`, in `/etc/open5gs/amf.yaml`, these keys (the others stay):

{amf_lines}
then `systemctl restart open5gs-amfd`. On `gnb2`, in `/etc/ueransim/gnb.yaml`:

```yaml
mcc: '{mcc}'
mnc: '{mnc}'
nci: '{nci}'
tac: {tac}
linkIp: {gnb}
ngapIp: {gnb}
gtpIp: {gnb}
amfConfigs:
  - address: {amf}
    port: 38412
```

then `systemctl restart ueransim-gnb`.
""": """
**Indice 3.** Sur `amf2`, dans `/etc/open5gs/amf.yaml`, ces clés (les autres restent) :

{amf_lines}
puis `systemctl restart open5gs-amfd`. Sur `gnb2`, dans `/etc/ueransim/gnb.yaml` :

```yaml
mcc: '{mcc}'
mnc: '{mnc}'
nci: '{nci}'
tac: {tac}
linkIp: {gnb}
ngapIp: {gnb}
gtpIp: {gnb}
amfConfigs:
  - address: {amf}
    port: 38412
```

puis `systemctl restart ueransim-gnb`.
""",
    """
**Solution.** On `amf2`, `/etc/open5gs/amf.yaml` (the shipped file with the N2 address, the PLMN in its three
places, the two tracking areas and the name):

```yaml
{amf_file}```

```bash
systemctl enable --now open5gs-amfd
```

On `gnb2`, `/etc/ueransim/gnb.yaml`:

```yaml
{gnb_file}```

```bash
systemctl enable --now ueransim-gnb
nr-cli {node} -e amf-list
```

The gNB's journal ends with `NG Setup procedure is successful`. With one tracking area only, the colleague's
cell is refused (`unknown-PLMN-or-SNPN`, the cause Open5GS gives for a tracking area it does not serve as
well). Its gNB id is **{gnb_id}** (`{gnb_hex}` in the capture; both forms are accepted): the value of
`gNB-ID` in its NG Setup Request (`tshark -i eth0 -f sctp -Y 'ngap.procedureCode == 21' -V` on `amf2`), or
`gnb_id` in `curl -s http://127.0.0.5:9090/gnb-info`.
""": """
**Solution.** Sur `amf2`, `/etc/open5gs/amf.yaml` (le fichier livré avec l'adresse N2, le PLMN à ses trois
endroits, les deux zones de suivi et le nom) :

```yaml
{amf_file}```

```bash
systemctl enable --now open5gs-amfd
```

Sur `gnb2`, `/etc/ueransim/gnb.yaml` :

```yaml
{gnb_file}```

```bash
systemctl enable --now ueransim-gnb
nr-cli {node} -e amf-list
```

Le journal du gNB se termine par `NG Setup procedure is successful`. Avec une seule zone de suivi, la cellule du
collègue est refusée (`unknown-PLMN-or-SNPN`, la cause qu'Open5GS donne aussi pour une zone de suivi qu'il ne
dessert pas). Son gNB id est **{gnb_id}** (`{gnb_hex}` dans la capture ; les deux formes sont acceptées) : la valeur
de `gNB-ID` dans son NG Setup Request (`tshark -i eth0 -f sctp -Y 'ngap.procedureCode == 21' -V` sur `amf2`), ou
`gnb_id` dans `curl -s http://127.0.0.5:9090/gnb-info`.
""",
    """
**Question.**

- the gNB id of the colleague's cell, in decimal or in hexadecimal: @@{gnb_id:[0-9a-fA-FxX]+}@@
""": """
**Question.**

- le gNB id de la cellule du collègue, en décimal ou en hexadécimal : @@{gnb_id:[0-9a-fA-FxX]+}@@
""",
    """
**Hint 1.** The colleague's cell sends its identity each time it tries your AMF: capture N2 on `amf2` and
decode the NG Setup Request (section @@ref:n2@@; the field is `gNB-ID`), or ask the AMF which gNBs it accepted
(its page `gnb-info`, section @@ref:tools@@). Once accepted the cell sends no NG Setup any more: restart your
AMF while the capture runs, the cell comes back within ten seconds (and your own gNB needs a restart).
""": """
**Indice 1.** La cellule du collègue envoie son identité chaque fois qu'elle essaie votre AMF : capturez N2 sur
`amf2` et décodez le NG Setup Request (section @@ref:n2@@ ; le champ est `gNB-ID`), ou demandez à l'AMF quels gNB il
a acceptés (sa page `gnb-info`, section @@ref:tools@@). Une fois acceptée, la cellule n'envoie plus de NG Setup :
redémarrez votre AMF pendant que la capture tourne, la cellule revient en moins de dix secondes (et votre propre
gNB a besoin d'un redémarrage).
""",
    "the AMF runs and listens on its N2 address": "l'AMF tourne et écoute sur son adresse N2",
    "the gNB of gnb2, with its PLMN, cell identity and tracking area, "
                                              "has its NG Setup accepted": "le gNB de gnb2, avec son PLMN, son identité de cellule et sa zone de suivi, a son NG Setup accepté",
    "the colleague's cell, in the second tracking area, is accepted too": "la cellule du collègue, dans la seconde zone de suivi, est acceptée aussi",
    "the AMF announces its name to its cells": "l'AMF annonce son nom à ses cellules",
    "gNB id of the colleague's cell": "gNB id de la cellule du collègue",
    "Part 3 — Registration, sessions and traffic": "Partie 3 — Enregistrement, sessions et trafic",
    "A phone, two PDU sessions": "Un téléphone, deux sessions PDU",
    """
You are a subscriber of the operator **{mcc}/{mnc}**, whose core and cell run on machines you cannot open. On
**`ue3`** you configure a phone (`/etc/ueransim/ue.yaml`, unit `ueransim-ue`).

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| IMSI | `{imsi}` |
| K | `{k}` |
| OPc | `{opc}` |
| Radio address of the cell | `{radio}` |
| Slice | SST 1 without SD |
| First data network | DNN `{dnn_a}`: the network `{net_a}`, a web server at `{dn_a}` |
| Second data network | DNN `{dnn_b}`: the network `{net_b}`, a web server at `{dn_b}` |

1. The phone **registers**.
2. It opens **two PDU sessions**, one per DNN.
3. Each data network is reached **through its own session**: add one route per network on `ue3`, so that
   `curl http://{dn_a}/` and `curl http://{dn_b}/` work without naming an interface. Each web server answers
   only the addresses of its own DNN.

Each web server answers a **code word** on its first line.
""": """
Vous êtes un abonné de l'opérateur **{mcc}/{mnc}**, dont le cœur et la cellule tournent sur des machines que vous
ne pouvez pas ouvrir. Sur **`ue3`** vous configurez un téléphone (`/etc/ueransim/ue.yaml`, unité `ueransim-ue`).

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| IMSI | `{imsi}` |
| K | `{k}` |
| OPc | `{opc}` |
| Adresse radio de la cellule | `{radio}` |
| Tranche | SST 1 sans SD |
| Premier réseau de données | DNN `{dnn_a}` : le réseau `{net_a}`, un serveur web à l'adresse `{dn_a}` |
| Second réseau de données | DNN `{dnn_b}` : le réseau `{net_b}`, un serveur web à l'adresse `{dn_b}` |

1. Le téléphone **s'enregistre**.
2. Il ouvre **deux sessions PDU**, une par DNN.
3. Chaque réseau de données est joint **par sa propre session** : ajoutez une route par réseau sur `ue3`, de sorte
   que `curl http://{dn_a}/` et `curl http://{dn_b}/` fonctionnent sans nommer d'interface. Chaque serveur web ne
   répond qu'aux adresses de son propre DNN.

Chaque serveur web répond un **mot de code** sur sa première ligne.
""",
    """
**Hint 1.** Section @@ref:registration@@ shows the phone's file, the commands that tell where it stands
(`nr-cli`), what the interfaces `uesimtun0` and `uesimtun1` are, and how to send a network through one of
them. Each entry of `sessions` is one PDU session.
""": """
**Indice 1.** La section @@ref:registration@@ montre le fichier du téléphone, les commandes qui disent où il en est
(`nr-cli`), ce que sont les interfaces `uesimtun0` et `uesimtun1`, et comment envoyer un réseau par l'une
d'elles. Chaque entrée de `sessions` est une session PDU.
""",
    """
**Hint 2.**

- After `systemctl restart ueransim-ue`, `journalctl -u ueransim-ue -n 30` tells the story:
  `Initial Registration is successful`, then one `PDU Session establishment is successful` and one
  `TUN interface[uesimtunN, address] is up` per session.
- `AUTN validation MAC mismatch` then `Authentication Reject received`: K or OPc is mistyped, or `opType` does
  not say `'OPC'`. `No PLMN could be selected`: `mcc` / `mnc` are not those of the cell.
  `PLMN selection failure, no cells in coverage`: `gnbSearchList` is not the radio address of the cell.
- `MM status received with cause [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]` and a session that stays
  `PS-ACTIVE-PENDING` in `nr-cli imsi-{imsi} -e ps-list`: the `apn` of that session is mistyped.
- Which interface is which DNN: `ps-list` gives the address of each `apn`, `ip -br addr` the address of each
  `uesimtunN`. Do not rely on the order.
- The routes vanish with the interfaces at each restart of the phone: set them last.
""": """
**Indice 2.**

- Après `systemctl restart ueransim-ue`, `journalctl -u ueransim-ue -n 30` raconte l'histoire :
  `Initial Registration is successful`, puis un `PDU Session establishment is successful` et un
  `TUN interface[uesimtunN, address] is up` par session.
- `AUTN validation MAC mismatch` puis `Authentication Reject received` : K ou OPc est mal tapé, ou `opType` ne
  dit pas `'OPC'`. `No PLMN could be selected` : `mcc` / `mnc` ne sont pas ceux de la cellule.
  `PLMN selection failure, no cells in coverage` : `gnbSearchList` n'est pas l'adresse radio de la cellule.
- `MM status received with cause [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]` et une session qui reste
  `PS-ACTIVE-PENDING` dans `nr-cli imsi-{imsi} -e ps-list` : l'`apn` de cette session est mal tapé.
- Quelle interface est quel DNN : `ps-list` donne l'adresse de chaque `apn`, `ip -br addr` l'adresse de chaque
  `uesimtunN`. Ne vous fiez pas à l'ordre.
- Les routes disparaissent avec les interfaces à chaque redémarrage du téléphone : mettez-les en dernier.
""",
    """
**Hint 3.** On `ue3`, in `/etc/ueransim/ue.yaml`, these keys (the others stay, `configured-nssai` and
`default-nssai` included):

{lines}
then `systemctl restart ueransim-ue`, and once both interfaces are up, with the interface that holds an address
of each pool (`{pool_a}` is `{dnn_a}`, `{pool_b}` is `{dnn_b}`):

```bash
ip -br addr show
ip route add {net_a} dev uesimtun0     # the interface whose address is in {pool_a}
ip route add {net_b} dev uesimtun1     # the interface whose address is in {pool_b}
```
""": """
**Indice 3.** Sur `ue3`, dans `/etc/ueransim/ue.yaml`, ces clés (les autres restent, `configured-nssai` et
`default-nssai` comprises) :

{lines}
puis `systemctl restart ueransim-ue`, et une fois les deux interfaces montées, avec l'interface qui porte une
adresse de chaque pool (`{pool_a}` est `{dnn_a}`, `{pool_b}` est `{dnn_b}`) :

```bash
ip -br addr show
ip route add {net_a} dev uesimtun0     # l'interface dont l'adresse est dans {pool_a}
ip route add {net_b} dev uesimtun1     # l'interface dont l'adresse est dans {pool_b}
```
""",
    """
**Solution.** On `ue3`, `/etc/ueransim/ue.yaml`:

```yaml
{ue_file}```

```bash
systemctl enable --now ueransim-ue
nr-cli imsi-{imsi} -e ps-list
ip -br addr show
```

The session of `{dnn_a}` has an address of `{pool_a}`, that of `{dnn_b}` an address of `{pool_b}`; usually
`uesimtun0` is the first entry of `sessions`, but the addresses decide. Then:

```bash
ip route add {net_a} dev uesimtun0     # the interface whose address is in {pool_a}
ip route add {net_b} dev uesimtun1     # the interface whose address is in {pool_b}
curl http://{dn_a}/
curl http://{dn_b}/
```

The code words are **{word_a}** and **{word_b}**. With the two routes exchanged, each server is silent: it
drops what does not come from its own pool.
""": """
**Solution.** Sur `ue3`, `/etc/ueransim/ue.yaml` :

```yaml
{ue_file}```

```bash
systemctl enable --now ueransim-ue
nr-cli imsi-{imsi} -e ps-list
ip -br addr show
```

La session de `{dnn_a}` a une adresse de `{pool_a}`, celle de `{dnn_b}` une adresse de `{pool_b}` ; d'habitude
`uesimtun0` est la première entrée de `sessions`, mais ce sont les adresses qui décident. Ensuite :

```bash
ip route add {net_a} dev uesimtun0     # l'interface dont l'adresse est dans {pool_a}
ip route add {net_b} dev uesimtun1     # l'interface dont l'adresse est dans {pool_b}
curl http://{dn_a}/
curl http://{dn_b}/
```

Les mots de code sont **{word_a}** et **{word_b}**. Avec les deux routes échangées, chaque serveur reste muet : il
jette ce qui ne vient pas de son propre pool.
""",
    """
**Question.**

- the code word of the web server of the first data network: @@{word_a:[A-Za-z0-9-]+}@@
- the code word of the web server of the second data network: @@{word_b:[A-Za-z0-9-]+}@@
""": """
**Question.**

- le mot de code du serveur web du premier réseau de données : @@{word_a:[A-Za-z0-9-]+}@@
- le mot de code du serveur web du second réseau de données : @@{word_b:[A-Za-z0-9-]+}@@
""",
    """
**Hint 1.** Each word is the first line of what `curl` prints for the address of that web server, once the
phone has its session on that DNN. Without a route, `curl --interface uesimtunN` sends a request through one
session (section @@ref:registration@@).
""": """
**Indice 1.** Chaque mot est la première ligne de ce que `curl` affiche pour l'adresse de ce serveur web, une fois
que le téléphone a sa session sur ce DNN. Sans route, `curl --interface uesimtunN` envoie une requête par une
session (section @@ref:registration@@).
""",
    "the phone of ue3 is registered": "le téléphone de ue3 est enregistré",
    "PDU session on the first DNN, with an address of its pool": "session PDU sur le premier DNN, avec une adresse de son pool",
    "PDU session on the second DNN, with an address of its pool": "session PDU sur le second DNN, avec une adresse de son pool",
    "the first data network is reached through its session": "le premier réseau de données est joint par sa session",
    "the second data network is reached through its session": "le second réseau de données est joint par sa session",
    "code word of the first data network": "mot de code du premier réseau de données",
    "code word of the second data network": "mot de code du second réseau de données",
    "Part 4 — The user plane": "Partie 4 — Le plan utilisateur",
    "A UPF between N4, N3 and N6": "Un UPF entre N4, N3 et N6",
    """
The operator **{mcc}/{mnc}** (machines you cannot open) asks you to run the UPF of its data network
`{dnn}` on **`upf4`**. Its SMF for this DNN already names your UPF and calls it every ten seconds or so; a cell
is ready on the N3 network; the data network is behind your third interface.

| | Interface of `upf4` | Your address | The other side |
|---|---|---|---|
| **N4** | `eth0` | `{n4}` | the SMF of this DNN, `{smf}` |
| **N3** | `eth1` | `{n3}` | a cell of the operator |
| **N6** | `eth2` | `{n6}` | the data network: a web server at `{dn}` |

Pool of the DNN `{dnn}`: `{pool}`, gateway `{gw}`.

1. **The UPF** (`/etc/open5gs/upf.yaml`, unit `open5gs-upfd`): PFCP on its N4 address, GTP-U on its N3
   address, the pool with its DNN.
2. **`ogstun`** carries the gateway address of the pool (`/etc/systemd/network/99-open5gs.network`).
3. **Routing**: `upf4` forwards between `ogstun` and N6 (it does not at start), and since the data network has
   no route to the pool, it hides the phones behind its own N6 address (source NAT, in an nftables table of
   your own).

**Testing.** The operator has a test phone in this DNN. From `upf4`:

```bash
curl {bench}/phone4      # switches the phone on, tells what it got and what the web server answered
```

**A phone that talks.** Another phone of the operator stays switched on in this DNN. Every few seconds it
sends a request that carries a **code word** to the web server, and about once a minute it attaches again.
Once your UPF works, look at this phone in captures of N4 and N3 (section @@ref:user-plane@@). The test phone
sends no code word.
""": """
L'opérateur **{mcc}/{mnc}** (des machines que vous ne pouvez pas ouvrir) vous demande de faire tourner l'UPF de
son réseau de données `{dnn}` sur **`upf4`**. Son SMF pour ce DNN nomme déjà votre UPF et l'appelle toutes les dix
secondes environ ; une cellule est prête sur le réseau N3 ; le réseau de données est derrière votre troisième
interface.

| | Interface de `upf4` | Votre adresse | L'autre côté |
|---|---|---|---|
| **N4** | `eth0` | `{n4}` | le SMF de ce DNN, `{smf}` |
| **N3** | `eth1` | `{n3}` | une cellule de l'opérateur |
| **N6** | `eth2` | `{n6}` | le réseau de données : un serveur web à l'adresse `{dn}` |

Pool du DNN `{dnn}` : `{pool}`, passerelle `{gw}`.

1. **L'UPF** (`/etc/open5gs/upf.yaml`, unité `open5gs-upfd`) : PFCP sur son adresse N4, GTP-U sur son adresse
   N3, le pool avec son DNN.
2. **`ogstun`** porte l'adresse de passerelle du pool (`/etc/systemd/network/99-open5gs.network`).
3. **Routage** : `upf4` route entre `ogstun` et N6 (il ne le fait pas au départ), et comme le réseau de données
   n'a pas de route vers le pool, il cache les téléphones derrière sa propre adresse N6 (NAT source, dans une
   table nftables à vous).

**Pour tester.** L'opérateur a un téléphone de test dans ce DNN. Depuis `upf4` :

```bash
curl {bench}/phone4      # allume le téléphone, dit ce qu'il a obtenu et ce que le serveur web a répondu
```

**Un téléphone qui parle.** Un autre téléphone de l'opérateur reste allumé dans ce DNN. Toutes les quelques
secondes il envoie au serveur web une requête qui porte un **mot de code**, et environ une fois par minute il
s'enregistre de nouveau. Une fois que votre UPF fonctionne, observez ce téléphone dans des captures de N4 et de N3
(section @@ref:user-plane@@). Le téléphone de test n'envoie aucun mot de code.
""",
    """
**Hint 1.** Section @@ref:user-plane@@ has the three steps in order: the file of the UPF, the file of
`ogstun` with `systemd-networkd`, then forwarding and NAT, with the commands that show each side.
""": """
**Indice 1.** La section @@ref:user-plane@@ donne les trois étapes dans l'ordre : le fichier de l'UPF, le fichier
de `ogstun` avec `systemd-networkd`, puis le routage et le NAT, avec les commandes qui montrent chaque côté.
""",
    """
**Hint 2.**

- `ss -lun` must show `{n4}:8805` and `{n3}:2152`. With `127.0.0.7` there, the SMF calls and nobody answers:
  `tshark -i eth0 -f 'udp port 8805'` shows its `PFCP Association Setup Request` alone.
- `grep associated /var/log/open5gs/upf.log`: `PFCP associated [{smf}]:8805` once the SMF's next call is
  answered (ten seconds or so).
- `ip -br addr show ogstun` must show `{gw}` once the UPF runs (before, the interface is `DOWN` without
  address). The shipped file gives it `10.45.0.1/16`.
- The test phone says `PDU Session Establishment Reject received [NETWORK_FAILURE]`: the SMF has no UPF yet
  (no association on N4).
- The phone has its session (`grep IPv4 /var/log/open5gs/upf.log`) but the web server never answers: look at
  N6 with `tshark -i eth2`. Nothing leaves: forwarding is off (`sysctl net.ipv4.ip_forward`). Requests leave
  with a source in `{pool}` and get no answer: the NAT is missing. When all is right the test phone shows
  what the web server saw: `client {n6}`.
- The machine may already have a table `ip nat` that the system manages (`nft list tables`): leave it and
  make a table of your own.
""": """
**Indice 2.**

- `ss -lun` doit montrer `{n4}:8805` et `{n3}:2152`. Avec `127.0.0.7` à la place, le SMF appelle et personne ne
  répond : `tshark -i eth0 -f 'udp port 8805'` montre son `PFCP Association Setup Request` seul.
- `grep associated /var/log/open5gs/upf.log` : `PFCP associated [{smf}]:8805` une fois que le prochain appel du
  SMF a reçu sa réponse (une dizaine de secondes).
- `ip -br addr show ogstun` doit montrer `{gw}` une fois que l'UPF tourne (avant, l'interface est `DOWN` sans
  adresse). Le fichier livré lui donne `10.45.0.1/16`.
- Le téléphone de test dit `PDU Session Establishment Reject received [NETWORK_FAILURE]` : le SMF n'a pas encore
  d'UPF (pas d'association sur N4).
- Le téléphone a sa session (`grep IPv4 /var/log/open5gs/upf.log`) mais le serveur web ne répond jamais : regardez
  N6 avec `tshark -i eth2`. Rien ne sort : le routage est désactivé (`sysctl net.ipv4.ip_forward`). Des requêtes
  sortent avec une source dans `{pool}` et ne reçoivent pas de réponse : le NAT manque. Quand tout est bon le
  téléphone de test montre ce que le serveur web a vu : `client {n6}`.
- La machine peut déjà avoir une table `ip nat` que le système gère (`nft list tables`) : laissez-la et
  faites une table à vous.
""",
    """
**Hint 3.** On `upf4`, in `/etc/open5gs/upf.yaml`, these keys (the IPv6 entry of `session` goes away):

{lines}
In `/etc/systemd/network/99-open5gs.network`, one `Address=` line in `[Network]`, in place of the two shipped
ones:

```ini
Address={gw}/{prefix}
```

then:

```bash
systemctl restart systemd-networkd
systemctl restart open5gs-upfd
sysctl -w net.ipv4.ip_forward=1
{nat}
```
""": """
**Indice 3.** Sur `upf4`, dans `/etc/open5gs/upf.yaml`, ces clés (l'entrée IPv6 de `session` disparaît) :

{lines}
Dans `/etc/systemd/network/99-open5gs.network`, une seule ligne `Address=` dans `[Network]`, à la place des deux
lignes livrées :

```ini
Address={gw}/{prefix}
```

puis :

```bash
systemctl restart systemd-networkd
systemctl restart open5gs-upfd
sysctl -w net.ipv4.ip_forward=1
{nat}
```
""",
    """
**Solution.** On `upf4`, `/etc/open5gs/upf.yaml`:

```yaml
{upf_file}```

`/etc/systemd/network/99-open5gs.network`:

```ini
{network_file}```

```bash
systemctl restart systemd-networkd
systemctl enable --now open5gs-upfd
sysctl -w net.ipv4.ip_forward=1
{nat}
```

Within ten seconds the log of the UPF says `PFCP associated [{smf}]:8805`; `curl {bench}/phone4` then shows
an active session and `client {n6}`, the address the web server saw.

The answers: the phone that talks has the address **{phone}** (a static address of its subscription: the field
*UE IP Address* of the PFCP Session Establishment Request,
`tshark -i eth0 -f 'udp port 8805' -Y 'pfcp.msg_type == 50' -T fields -e pfcp.ue_ip_addr_ipv4`, the inner
source of its packets on N3, or the line `UE F-SEID … IPv4[…]` of the UPF's log; the test phone, which also
shows there at each evaluation, has another address); its gNB is at **{gnb}** on N3
(the outer source of its GTP-U packets, or *Outer Header Creation* in the Session Modification Request); the
code word is **{word}** (`tshark -i eth1 -f 'udp port 2152' -Y http.request -T fields -e ip.src -e
http.request.uri`, or the same request on N6 after the NAT).
""": """
**Solution.** Sur `upf4`, `/etc/open5gs/upf.yaml` :

```yaml
{upf_file}```

`/etc/systemd/network/99-open5gs.network` :

```ini
{network_file}```

```bash
systemctl restart systemd-networkd
systemctl enable --now open5gs-upfd
sysctl -w net.ipv4.ip_forward=1
{nat}
```

En moins de dix secondes le fichier journal de l'UPF dit `PFCP associated [{smf}]:8805` ; `curl {bench}/phone4`
montre alors une session active et `client {n6}`, l'adresse que le serveur web a vue.

Les réponses : le téléphone qui parle a l'adresse **{phone}** (une adresse fixe de son abonnement : le champ
*UE IP Address* du PFCP Session Establishment Request,
`tshark -i eth0 -f 'udp port 8805' -Y 'pfcp.msg_type == 50' -T fields -e pfcp.ue_ip_addr_ipv4`, la source
interne de ses paquets sur N3, ou la ligne `UE F-SEID … IPv4[…]` du fichier journal de l'UPF ; le téléphone de
test, qui y apparaît aussi à chaque évaluation, a une autre adresse) ; son gNB est à l'adresse **{gnb}** sur N3
(la source externe de ses paquets GTP-U, ou *Outer Header Creation* dans le Session Modification Request) ; le
mot de code est **{word}** (`tshark -i eth1 -f 'udp port 2152' -Y http.request -T fields -e ip.src -e
http.request.uri`, ou la même requête sur N6 après le NAT).
""",
    """
**Question.** About the phone that sends the code word:

- the address the SMF gave it: @@{phone:[0-9.]+}@@
- the N3 address of the gNB that carries it: @@{gnb:[0-9.]+}@@
- the code word it sends: @@{word:[A-Za-z0-9-]+}@@
""": """
**Question.** À propos du téléphone qui envoie le mot de code :

- l'adresse que le SMF lui a donnée : @@{phone:[0-9.]+}@@
- l'adresse N3 du gNB qui le porte : @@{gnb:[0-9.]+}@@
- le mot de code qu'il envoie : @@{word:[A-Za-z0-9-]+}@@
""",
    """
**Hint 1.** The three values travel through `upf4` once the phone that talks has its session. Its address is
what the SMF tells the UPF in the *PFCP Session Establishment Request* on N4 (sent when a phone attaches: wait
for the next time, and mind the test phone, which attaches at each evaluation), and the inner source of its
packets on N3. The gNB is the outer source of those packets. The
code word is in the address the phone asks the web server for. Section @@ref:user-plane@@ has the `tshark`
commands and how a field that exists twice is printed.
""": """
**Indice 1.** Les trois valeurs passent par `upf4` une fois que le téléphone qui parle a sa session. Son adresse
est ce que le SMF dit à l'UPF dans le *PFCP Session Establishment Request* sur N4 (envoyé quand un téléphone
s'enregistre : attendez la prochaine fois, et prenez garde au téléphone de test, qui s'enregistre à chaque
évaluation), et la source interne de ses paquets sur N3. Le gNB est la source externe de ces paquets. Le
mot de code est dans l'adresse que le téléphone demande au serveur web. La section @@ref:user-plane@@ donne les
commandes `tshark` et la façon dont un champ qui existe deux fois est affiché.
""",
    "the UPF runs with PFCP on its N4 address, GTP-U on its N3 address "
                                              "and the gateway of the pool on ogstun": "l'UPF tourne avec PFCP sur son adresse N4, GTP-U sur son adresse N3 et la passerelle du pool sur ogstun",
    "a phone of the operator gets a session through this UPF": "un téléphone de l'opérateur obtient une session par cet UPF",
    "the phone reaches the data network, which sees the N6 address of "
                                              "the UPF": "le téléphone joint le réseau de données, qui voit l'adresse N6 de l'UPF",
    "address of the phone": "adresse du téléphone",
    "N3 address of the gNB": "adresse N3 du gNB",
    "code word sent by the phone": "mot de code envoyé par le téléphone",
    "Part 5 — A second slice": "Partie 5 — Une seconde tranche",
    "A second slice with its own SMF and UPF": "Une seconde tranche avec son propre SMF et son propre UPF",
    """
The operator **{mcc}/{mnc}** has one slice, served by the SMF and the UPF of its core (machines you cannot
open). It adds a second slice for a customer, with an SMF and a UPF of its own: yours, on **`smf5`** and
**`upf5`**. The AMF, the NSSF, the cells and the subscribers already know the new slice; its phones register,
ask for a session and get none, because no SMF takes it.

| | |
|---|---|
| The existing slice | SST 1, SD `{sd_a}`, DNN `{dnn_a}` |
| **The new slice** | SST 1, SD `{sd_b}`, DNN `{dnn_b}` |
| Pool of the new DNN | `{pool}`, gateway `{gw}` |
| The SCP of the operator | `http://{scp}:7777` |

| Machine | Interface | Address | For |
|---|---|---|---|
| `smf5` | `eth0` | `{sbi}` | SBI: where the core reaches your SMF |
| `smf5` | `eth1` | `{smf_n4}` | N4 |
| `upf5` | `eth0` | `{upf_n4}` | N4 |
| `upf5` | `eth1` | `{upf_n3}` | N3: a cell of the operator is on this network |

1. **The UPF** (`upf5`: `/etc/open5gs/upf.yaml`, unit `open5gs-upfd`): PFCP on its N4 address, GTP-U on its N3
   address, the pool with its DNN, and `ogstun` with the gateway of the pool.
2. **The SMF** (`smf5`: `/etc/open5gs/smf.yaml`, unit `open5gs-smfd`): its SBI server on its SBI address, the
   operator's SCP as its client, PFCP on its N4 address with `upf5` as its UPF, the pool with its DNN, and an
   `info` section that says it takes **this slice and this DNN, nothing else**.

The phones of the existing slice must stay with the operator's own SMF: an SMF that registers without saying
what it takes is a candidate for every session.

**Testing.** The operator has one test phone in each slice. From `upf5`:

```bash
curl {bench}/slice_b     # the phone of the new slice: its session, a ping of the gateway of its pool
curl {bench}/slice_a     # the phone of the existing slice
curl {bench}/all
```
""": """
L'opérateur **{mcc}/{mnc}** a une tranche, desservie par le SMF et l'UPF de son cœur (des machines que vous ne
pouvez pas ouvrir). Il ajoute une seconde tranche pour un client, avec un SMF et un UPF à elle : les vôtres, sur
**`smf5`** et **`upf5`**. L'AMF, le NSSF, les cellules et les abonnés connaissent déjà la nouvelle tranche ; ses
téléphones s'enregistrent, demandent une session et n'en obtiennent pas, parce qu'aucun SMF ne la prend.

| | |
|---|---|
| La tranche existante | SST 1, SD `{sd_a}`, DNN `{dnn_a}` |
| **La nouvelle tranche** | SST 1, SD `{sd_b}`, DNN `{dnn_b}` |
| Pool du nouveau DNN | `{pool}`, passerelle `{gw}` |
| Le SCP de l'opérateur | `http://{scp}:7777` |

| Machine | Interface | Adresse | Pour |
|---|---|---|---|
| `smf5` | `eth0` | `{sbi}` | SBI : où le cœur joint votre SMF |
| `smf5` | `eth1` | `{smf_n4}` | N4 |
| `upf5` | `eth0` | `{upf_n4}` | N4 |
| `upf5` | `eth1` | `{upf_n3}` | N3 : une cellule de l'opérateur est sur ce réseau |

1. **L'UPF** (`upf5` : `/etc/open5gs/upf.yaml`, unité `open5gs-upfd`) : PFCP sur son adresse N4, GTP-U sur son
   adresse N3, le pool avec son DNN, et `ogstun` avec la passerelle du pool.
2. **Le SMF** (`smf5` : `/etc/open5gs/smf.yaml`, unité `open5gs-smfd`) : son serveur SBI sur son adresse SBI, le
   SCP de l'opérateur comme client, PFCP sur son adresse N4 avec `upf5` comme UPF, le pool avec son DNN, et une
   section `info` qui dit qu'il prend **cette tranche et ce DNN, rien d'autre**.

Les téléphones de la tranche existante doivent rester avec le SMF de l'opérateur : un SMF qui s'enregistre sans
dire ce qu'il prend est candidat pour toutes les sessions.

**Pour tester.** L'opérateur a un téléphone de test dans chaque tranche. Depuis `upf5` :

```bash
curl {bench}/slice_b     # le téléphone de la nouvelle tranche : sa session, un ping de la passerelle de son pool
curl {bench}/slice_a     # le téléphone de la tranche existante
curl {bench}/all
```
""",
    """
**Hint 1.** Section @@ref:slices@@ shows the file of an SMF on a machine of its own, key by key, and what its
`info` section does; section @@ref:user-plane@@ has the file of the UPF and `ogstun`. Start with the UPF: the
SMF needs it.
""": """
**Indice 1.** La section @@ref:slices@@ montre le fichier d'un SMF sur une machine à lui, clé par clé, et ce que
fait sa section `info` ; la section @@ref:user-plane@@ donne le fichier de l'UPF et `ogstun`. Commencez par
l'UPF : le SMF en a besoin.
""",
    """
**Hint 2.**

- `upf5`: `ss -lun` shows `{upf_n4}:8805` and `{upf_n3}:2152`, and once the UPF runs `ip -br addr show ogstun`
  shows `{gw}`.
- `smf5`, in `/var/log/open5gs/smf.log` after a restart: `pfcp_server() [{smf_n4}]:8805`,
  `nghttp2_server() [http://{sbi}]:7777` and `NF registered`. Lines that repeat
  `Failed to connect to 127.0.0.200`: the `scp` client still has the shipped address.
  `Retry association with peer failed [127.0.0.7]:8805`: `pfcp.client.upf` still names the shipped UPF.
- On `upf5`, `grep associated /var/log/open5gs/upf.log` gives `PFCP associated [{smf_n4}]:8805` when the two
  agree on N4.
- What the test phone of the new slice says tells where its request went.
  `SM forwarding failure … cause[PAYLOAD_NOT_FORWARDED]`: no SMF takes this slice and DNN (yours is not
  registered, or its `info` names another slice or DNN).
  `PDU Session Establishment Reject received [INSUFFICIENT_RESOURCES_FOR_SPECIFIC_SLICE_AND_DNN]`: your SMF
  registered the address `127.0.0.4` (its `sbi.server` was left as shipped), which on the core is the
  operator's own SMF: the request went there. `… Reject received [NETWORK_FAILURE]`: your SMF got the request
  and has no UPF.
- Each session your SMF creates leaves a line `UE SUPI[…] DNN[…] IPv4[…]` in its log. One with the DNN
  `{dnn_a}`: your SMF takes the other slice, its `info` is missing or too wide.
- In the Open5GS files an SD is six hexadecimal digits without quotes and without `0x`: `sd: {sd_b}`.
""": """
**Indice 2.**

- `upf5` : `ss -lun` montre `{upf_n4}:8805` et `{upf_n3}:2152`, et une fois que l'UPF tourne
  `ip -br addr show ogstun` montre `{gw}`.
- `smf5`, dans `/var/log/open5gs/smf.log` après un redémarrage : `pfcp_server() [{smf_n4}]:8805`,
  `nghttp2_server() [http://{sbi}]:7777` et `NF registered`. Des lignes qui répètent
  `Failed to connect to 127.0.0.200` : le client `scp` a encore l'adresse livrée.
  `Retry association with peer failed [127.0.0.7]:8805` : `pfcp.client.upf` nomme encore l'UPF livré.
- Sur `upf5`, `grep associated /var/log/open5gs/upf.log` donne `PFCP associated [{smf_n4}]:8805` quand les deux
  s'accordent sur N4.
- Ce que dit le téléphone de test de la nouvelle tranche indique où sa demande est allée.
  `SM forwarding failure … cause[PAYLOAD_NOT_FORWARDED]` : aucun SMF ne prend cette tranche et ce DNN (le vôtre
  n'est pas enregistré, ou son `info` nomme une autre tranche ou un autre DNN).
  `PDU Session Establishment Reject received [INSUFFICIENT_RESOURCES_FOR_SPECIFIC_SLICE_AND_DNN]` : votre SMF a
  enregistré l'adresse `127.0.0.4` (son `sbi.server` est resté tel que livré), qui sur le cœur est le SMF de
  l'opérateur : la demande est allée là. `… Reject received [NETWORK_FAILURE]` : votre SMF a reçu la demande
  et n'a pas d'UPF.
- Chaque session que crée votre SMF laisse une ligne `UE SUPI[…] DNN[…] IPv4[…]` dans son fichier journal. Une
  ligne avec le DNN `{dnn_a}` : votre SMF prend l'autre tranche, son `info` manque ou est trop large.
- Dans les fichiers d'Open5GS un SD est fait de six chiffres hexadécimaux sans guillemets et sans `0x` :
  `sd: {sd_b}`.
""",
    """
**Hint 3.** On `upf5`, in `/etc/open5gs/upf.yaml`, these keys (the IPv6 entry of `session` goes away):

{upf_lines}
in `/etc/systemd/network/99-open5gs.network` the line `Address={gw}/{prefix}` in place of the two shipped
`Address=` lines, then `systemctl restart systemd-networkd` and `systemctl restart open5gs-upfd`.

On `smf5`, in `/etc/open5gs/smf.yaml`, these keys (the IPv6 entry of `session` goes away; `gtpc`, `gtpu`,
`metrics`, `dns`, `mtu` stay):

{smf_lines}
then `systemctl restart open5gs-smfd`.
""": """
**Indice 3.** Sur `upf5`, dans `/etc/open5gs/upf.yaml`, ces clés (l'entrée IPv6 de `session` disparaît) :

{upf_lines}
dans `/etc/systemd/network/99-open5gs.network` la ligne `Address={gw}/{prefix}` à la place des deux lignes
`Address=` livrées, puis `systemctl restart systemd-networkd` et `systemctl restart open5gs-upfd`.

Sur `smf5`, dans `/etc/open5gs/smf.yaml`, ces clés (l'entrée IPv6 de `session` disparaît ; `gtpc`, `gtpu`,
`metrics`, `dns`, `mtu` restent) :

{smf_lines}
puis `systemctl restart open5gs-smfd`.
""",
    """
**Solution.** On `upf5`, `/etc/open5gs/upf.yaml`:

```yaml
{upf_file}```

`/etc/systemd/network/99-open5gs.network`:

```ini
{network_file}```

```bash
systemctl restart systemd-networkd
systemctl enable --now open5gs-upfd
```

On `smf5`, `/etc/open5gs/smf.yaml` (no `freeDiameter` line: it is for 4G; leaving the shipped one is harmless):

```yaml
{smf_file}```

```bash
systemctl enable --now open5gs-smfd
grep -e registered -e associated /var/log/open5gs/smf.log
```

The SMF registers in the NRF through the SCP with `{sbi}` and its `info`; the AMF then finds it for the slice
SD `{sd_b}` and the DNN `{dnn_b}` only (`curl {bench}/all`: both phones have a session, each in its own pool).
Without `info` its profile names no slice (`smfInfo` is absent): the first line of the evaluation of this part
stays at 0, because such an SMF is a candidate for the sessions of the slice SD `{sd_a}` too. In the runs made
when this lab was written the operator's SMF kept its own phones all the same; nothing guarantees it, and the
last line of the evaluation checks that they still get an address of the operator's pool.
""": """
**Solution.** Sur `upf5`, `/etc/open5gs/upf.yaml` :

```yaml
{upf_file}```

`/etc/systemd/network/99-open5gs.network` :

```ini
{network_file}```

```bash
systemctl restart systemd-networkd
systemctl enable --now open5gs-upfd
```

Sur `smf5`, `/etc/open5gs/smf.yaml` (pas de ligne `freeDiameter` : elle sert à la 4G ; laisser celle du fichier
livré ne gêne pas) :

```yaml
{smf_file}```

```bash
systemctl enable --now open5gs-smfd
grep -e registered -e associated /var/log/open5gs/smf.log
```

Le SMF s'enregistre dans le NRF par le SCP avec `{sbi}` et son `info` ; l'AMF le trouve alors pour la tranche
SD `{sd_b}` et le DNN `{dnn_b}` seulement (`curl {bench}/all` : les deux téléphones ont une session, chacun dans
son propre pool). Sans `info` son profil ne nomme aucune tranche (`smfInfo` est absent) : la première ligne de
l'évaluation de cette partie reste à 0, parce qu'un tel SMF est candidat aussi pour les sessions de la tranche
SD `{sd_a}`. Dans les essais faits quand ce TP a été écrit, le SMF de l'opérateur a tout de même gardé ses propres
téléphones ; rien ne le garantit, et la dernière ligne de l'évaluation vérifie qu'ils obtiennent toujours une
adresse du pool de l'opérateur.
""",
    "the SMF is registered in the NRF for its slice and its DNN, and "
                                              "for nothing else": "le SMF est enregistré dans le NRF pour sa tranche et son DNN, et pour rien d'autre",
    "a phone of the new slice gets a session from this SMF": "un téléphone de la nouvelle tranche obtient une session de ce SMF",
    "its packets go through this UPF": "ses paquets passent par cet UPF",
    "a phone of the existing slice is still served by the operator's "
                                              "own SMF": "un téléphone de la tranche existante est toujours servi par le SMF de l'opérateur",
    "Part 6 — Troubleshooting": "Partie 6 — Dépannage",
    "Troubleshooting: a cell and a phone that do not work": "Dépannage : une cellule et un téléphone qui ne marchent pas",
    """
The operator **{mcc}/{mnc}** (its core is on machines you cannot open) had a cell and a phone installed by a
contractor, on **`gnb6`** and **`ue6`**. Both are configured and started, and the phone has no service. There
are **three faults** in `/etc/ueransim/gnb.yaml` of `gnb6` and `/etc/ueransim/ue.yaml` of `ue6`. Here is what
the operator ordered:

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| N2 address of the AMF | `{amf}` |
| Tracking area of the cell | `{tac}` |
| Slice | SST 1, SD `{sd}` |
| DNN | `{dnn}`; pool `{pool}`, gateway `{gw}` |
| `gnb6` | NCI `{nci}`; radio address `{radio}` (`eth1`); N2 and N3 address `{n2}` (`eth0`) |
| N3 address of the operator's UPF | `{upf}`; `gnb6` already has its route to it |
| The SIM of `ue6` | IMSI `{imsi}`, K `{k}`, **OP** `{op}` (an OP, not an OPc) |

Find and repair the three faults, stage by stage (section @@ref:troubleshooting@@): the cell accepted by the
AMF, the phone registered, its session active with an address of the pool, and
`ping -I uesimtun0 {gw}` answered from `ue6`.
""": """
L'opérateur **{mcc}/{mnc}** (son cœur est sur des machines que vous ne pouvez pas ouvrir) a fait installer une
cellule et un téléphone par un sous-traitant, sur **`gnb6`** et **`ue6`**. Les deux sont configurés et démarrés,
et le téléphone n'a pas de service. Il y a **trois pannes** dans `/etc/ueransim/gnb.yaml` de `gnb6` et
`/etc/ueransim/ue.yaml` de `ue6`. Voici ce que l'opérateur avait commandé :

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| Adresse N2 de l'AMF | `{amf}` |
| Zone de suivi de la cellule | `{tac}` |
| Tranche | SST 1, SD `{sd}` |
| DNN | `{dnn}` ; pool `{pool}`, passerelle `{gw}` |
| `gnb6` | NCI `{nci}` ; adresse radio `{radio}` (`eth1`) ; adresse N2 et N3 `{n2}` (`eth0`) |
| Adresse N3 de l'UPF de l'opérateur | `{upf}` ; `gnb6` a déjà sa route vers elle |
| La SIM de `ue6` | IMSI `{imsi}`, K `{k}`, **OP** `{op}` (un OP, pas un OPc) |

Trouvez et réparez les trois pannes, étape par étape (section @@ref:troubleshooting@@) : la cellule acceptée par
l'AMF, le téléphone enregistré, sa session active avec une adresse du pool, et
`ping -I uesimtun0 {gw}` qui reçoit ses réponses depuis `ue6`.
""",
    """
**Hint 1.** Section @@ref:troubleshooting@@ gives the four stages, the command that checks each and where its
cause shows. Go in that order and repair one fault at a time: a later stage cannot work before the earlier
ones. `nr-cli --dump` gives the names of the nodes on each machine.
""": """
**Indice 1.** La section @@ref:troubleshooting@@ donne les quatre étapes, la commande qui vérifie chacune et
l'endroit où sa cause se voit. Suivez cet ordre et réparez une panne à la fois : une étape ne peut pas fonctionner
avant celles qui la précèdent. `nr-cli --dump` donne les noms des nœuds sur chaque machine.
""",
    """
**Hint 2.** What each fault looks like:

- **The cell.** `journalctl -u ueransim-gnb -n 20` on `gnb6`.
  `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN`: the AMF does not serve the PLMN **or the
  tracking area** the cell announces: compare `nr-cli <gnb> -e info` with the table. The journal stops at
  `Trying to establish SCTP connection... (address:38412)` and `nr-cli` answers `unable process command`: the
  cell waits for an AMF that is not at that address.
- **The phone.** `journalctl -u ueransim-ue -n 30` on `ue6`. `No PLMN could be selected` and
  `LIMITED-SERVICE`: the phone looks for another PLMN than the cell's. `AUTN validation MAC mismatch` then
  `Authentication Reject received`: its K is wrong, or `opType` says the wrong kind of key.
- **The session.** `MM status received with cause [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]`, and
  `nr-cli <ue> -e ps-list` shows `PS-ACTIVE-PENDING` without address: the `apn` or the `slice` of the session is
  not what the subscription has. The slice it shows is the one the phone asked for.
- **The packets.** Session `PS-ACTIVE`, an address of the pool, and `ping -I uesimtun0` loses everything: the
  tunnel has a wrong end. `nr-cli <gnb> -e info` shows `gtp-ip`, the address the cell gives the UPF for its
  tunnels: it must be its N3 address.

Restart `ueransim-gnb` after a change on `gnb6`, then `ueransim-ue` on `ue6` to make the phone try again at
once (a phone that was refused does not try again by itself).
""": """
**Indice 2.** À quoi ressemble chaque panne :

- **La cellule.** `journalctl -u ueransim-gnb -n 20` sur `gnb6`.
  `NG Setup procedure is failed. Cause: misc/unknown-PLMN-or-SNPN` : l'AMF ne dessert pas le PLMN **ou la
  zone de suivi** que la cellule annonce : comparez `nr-cli <gnb> -e info` avec le tableau. Le journal s'arrête à
  `Trying to establish SCTP connection... (address:38412)` et `nr-cli` répond `unable process command` : la
  cellule attend un AMF qui n'est pas à cette adresse.
- **Le téléphone.** `journalctl -u ueransim-ue -n 30` sur `ue6`. `No PLMN could be selected` et
  `LIMITED-SERVICE` : le téléphone cherche un autre PLMN que celui de la cellule. `AUTN validation MAC mismatch`
  puis `Authentication Reject received` : son K est faux, ou `opType` annonce le mauvais type de clé.
- **La session.** `MM status received with cause [DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED]`, et
  `nr-cli <ue> -e ps-list` montre `PS-ACTIVE-PENDING` sans adresse : l'`apn` ou le `slice` de la session n'est
  pas ce qu'a l'abonnement. La tranche affichée est celle que le téléphone a demandée.
- **Les paquets.** Session `PS-ACTIVE`, une adresse du pool, et `ping -I uesimtun0` perd tout : le
  tunnel a une mauvaise extrémité. `nr-cli <gnb> -e info` montre `gtp-ip`, l'adresse que la cellule donne à l'UPF
  pour ses tunnels : ce doit être son adresse N3.

Redémarrez `ueransim-gnb` après une modification sur `gnb6`, puis `ueransim-ue` sur `ue6` pour que le téléphone
réessaie tout de suite (un téléphone qui a été refusé ne réessaie pas de lui-même).
""",
    """
**Hint 3.** The lines that may be wrong, as they must be. On `gnb6`, `/etc/ueransim/gnb.yaml`:

```yaml
mcc: '{mcc}'
mnc: '{mnc}'
tac: {tac}
gtpIp: {n2}
amfConfigs:
  - address: {amf}
```

On `ue6`, `/etc/ueransim/ue.yaml`:

```yaml
mcc: '{mcc}'
mnc: '{mnc}'
key: '{k}'
op: '{op}'
opType: 'OP'
sessions:
  - type: 'IPv4'
    apn: '{dnn}'
    slice:
      sst: 1
      sd: 0x{sd}
```

then `systemctl restart ueransim-gnb` on `gnb6`, and `systemctl restart ueransim-ue` on `ue6`.
""": """
**Indice 3.** Les lignes qui peuvent être fausses, telles qu'elles doivent être. Sur `gnb6`,
`/etc/ueransim/gnb.yaml` :

```yaml
mcc: '{mcc}'
mnc: '{mnc}'
tac: {tac}
gtpIp: {n2}
amfConfigs:
  - address: {amf}
```

Sur `ue6`, `/etc/ueransim/ue.yaml` :

```yaml
mcc: '{mcc}'
mnc: '{mnc}'
key: '{k}'
op: '{op}'
opType: 'OP'
sessions:
  - type: 'IPv4'
    apn: '{dnn}'
    slice:
      sst: 1
      sd: 0x{sd}
```

puis `systemctl restart ueransim-gnb` sur `gnb6`, et `systemctl restart ueransim-ue` sur `ue6`.
""",
    """
**Solution.** The three faults of this project (one per family: the NG Setup, the registration, the session
or its packets):

{repairs}

```bash
systemctl restart ueransim-gnb     # on gnb6, after its change(s)
nr-cli {gnb} -e amf-list           # then 'amf-info <id>': state: CONNECTED
systemctl restart ueransim-ue      # on ue6
nr-cli {ue} -e ps-list
ping -c 2 -I uesimtun0 {gw}
```

The messages are those of section @@ref:troubleshooting@@: `unknown-PLMN-or-SNPN` for a wrong MNC or tracking
area of the cell, a journal that stops at `Trying to establish SCTP connection` for a wrong AMF address,
`No PLMN could be selected` for a wrong MNC of the phone, `AUTN validation MAC mismatch` for a wrong K or an OP
declared as OPc, `DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED` for a wrong DNN or SD of the session, and an active
session without traffic for a `gtpIp` that is the radio address of the cell (the UPF has no route to it).
""": """
**Solution.** Les trois pannes de ce projet (une par famille : le NG Setup, l'enregistrement, la session
ou ses paquets) :

{repairs}

```bash
systemctl restart ueransim-gnb     # sur gnb6, après sa ou ses modifications
nr-cli {gnb} -e amf-list           # puis 'amf-info <id>' : state: CONNECTED
systemctl restart ueransim-ue      # sur ue6
nr-cli {ue} -e ps-list
ping -c 2 -I uesimtun0 {gw}
```

Les messages sont ceux de la section @@ref:troubleshooting@@ : `unknown-PLMN-or-SNPN` pour un mauvais MNC ou une
mauvaise zone de suivi de la cellule, un journal qui s'arrête à `Trying to establish SCTP connection` pour une
mauvaise adresse de l'AMF, `No PLMN could be selected` pour un mauvais MNC du téléphone,
`AUTN validation MAC mismatch` pour un K faux ou un OP déclaré comme OPc, `DNN_NOT_SUPPORTED_OR_NOT_SUBSCRIBED`
pour un mauvais DNN ou un mauvais SD de la session, et une session active sans trafic pour un `gtpIp` qui est
l'adresse radio de la cellule (l'UPF n'a pas de route vers elle).
""",
    "the NG Setup of the cell is accepted": "le NG Setup de la cellule est accepté",
    "the phone is registered": "le téléphone est enregistré",
    "its PDU session is active, with an address of the pool": "sa session PDU est active, avec une adresse du pool",
    "packets go through the session": "les paquets passent par la session",
    "Bonus — A concealed identity": "Bonus — Une identité dissimulée",
    "Bonus: a phone that hides its identity": "Bonus : un téléphone qui cache son identité",
    """
On **`ue7`**, configure a second phone of the operator **{mcc}/{mnc}** (the operator and the cell of part 3,
which you need not have done) that **never sends its identity in clear**: it conceals it with the protection
scheme **profile A** and the operator's home network key (section @@ref:suci@@).

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| IMSI | `{imsi}` |
| K | `{k}` |
| OPc | `{opc}` |
| Radio address of the cell | `{radio}` |
| DNN | `{dnn}`, slice SST 1 without SD |
| Home network public key (profile A) | `{public}` |
| Identifier of this key | `{key_id}` |

The phone must be registered, and the operator must have received a concealed identity made with this key: its
AMF keeps the SUCI of each phone, and the evaluation reads it there.
""": """
Sur **`ue7`**, configurez un second téléphone de l'opérateur **{mcc}/{mnc}** (l'opérateur et la cellule de la
partie 3, que vous n'avez pas besoin d'avoir faite) qui **n'envoie jamais son identité en clair** : il la dissimule
avec le schéma de protection **profil A** et la clé du réseau d'origine de l'opérateur (section @@ref:suci@@).

| | |
|---|---|
| PLMN | MCC `{mcc}`, MNC `{mnc}` |
| IMSI | `{imsi}` |
| K | `{k}` |
| OPc | `{opc}` |
| Adresse radio de la cellule | `{radio}` |
| DNN | `{dnn}`, tranche SST 1 sans SD |
| Clé publique du réseau d'origine (profil A) | `{public}` |
| Identifiant de cette clé | `{key_id}` |

Le téléphone doit être enregistré, et l'opérateur doit avoir reçu une identité dissimulée faite avec cette clé :
son AMF garde le SUCI de chaque téléphone, et l'évaluation l'y lit.
""",
    """
**Hint 1.** Section @@ref:suci@@ explains the three keys of the phone's file that decide what its SUCI is, and
section @@ref:registration@@ the rest of the file. A phone left with the null scheme registers too, with its
subscriber number readable in its SUCI: that is not what is asked.
""": """
**Indice 1.** La section @@ref:suci@@ explique les trois clés du fichier du téléphone qui décident de ce qu'est
son SUCI, et la section @@ref:registration@@ le reste du fichier. Un téléphone laissé avec le schéma nul
s'enregistre aussi, avec son numéro d'abonné lisible dans son SUCI : ce n'est pas ce qui est demandé.
""",
    """
**Hint 2.**

- The public key and its identifier go together: the operator's UDM finds its private key by the identifier.
  With another identifier, or with the key of the sample file, the phone is refused:
  `Initial Registration failed [FIVEG_SERVICES_NOT_ALLOWED]` in `journalctl -u ueransim-ue -n 20` on `ue7`.
- To see what the phone sends, capture its radio link while it starts:
  `tshark -i eth0 -f 'udp port 4997' -Y nas-5gs -V | grep -A7 'Type of identity: SUCI'`, then
  `systemctl restart ueransim-ue` in another terminal. With profile A the line `Protection scheme Id` says
  `ECIES scheme profile A (1)` and a `Scheme output` replaces the `MSIN` line.
- After a successful registration `nr-cli imsi-{imsi} -e status` shows `stored-suci: no-identity`: the phone
  now uses the temporary identity the AMF gave it. It is no proof of anything.
""": """
**Indice 2.**

- La clé publique et son identifiant vont ensemble : l'UDM de l'opérateur trouve sa clé privée par l'identifiant.
  Avec un autre identifiant, ou avec la clé du fichier d'exemple, le téléphone est refusé :
  `Initial Registration failed [FIVEG_SERVICES_NOT_ALLOWED]` dans `journalctl -u ueransim-ue -n 20` sur `ue7`.
- Pour voir ce qu'envoie le téléphone, capturez son lien radio pendant qu'il démarre :
  `tshark -i eth0 -f 'udp port 4997' -Y nas-5gs -V | grep -A7 'Type of identity: SUCI'`, puis
  `systemctl restart ueransim-ue` dans un autre terminal. Avec le profil A la ligne `Protection scheme Id` dit
  `ECIES scheme profile A (1)` et un `Scheme output` remplace la ligne `MSIN`.
- Après un enregistrement réussi `nr-cli imsi-{imsi} -e status` montre `stored-suci: no-identity` : le téléphone
  utilise maintenant l'identité temporaire que l'AMF lui a donnée. Cela ne prouve rien.
""",
    """
**Hint 3.** On `ue7`, in `/etc/ueransim/ue.yaml`, these keys (the others stay):

{lines}
then `systemctl restart ueransim-ue`.
""": """
**Indice 3.** Sur `ue7`, dans `/etc/ueransim/ue.yaml`, ces clés (les autres restent) :

{lines}
puis `systemctl restart ueransim-ue`.
""",
    """
**Solution.** On `ue7`, `/etc/ueransim/ue.yaml`:

```yaml
{ue_file}```

```bash
systemctl enable --now ueransim-ue
nr-cli imsi-{imsi} -e status
```

The operator's AMF then records `suci-0-{mcc}-{mnc}-0000-1-{key_id}-…`: scheme 1 (profile A), key {key_id},
and a scheme output in place of the subscriber number. The private key of this instance is on the hidden core
only (`{hnet}`); the keys the Open5GS package ships are not used.
""": """
**Solution.** Sur `ue7`, `/etc/ueransim/ue.yaml` :

```yaml
{ue_file}```

```bash
systemctl enable --now ueransim-ue
nr-cli imsi-{imsi} -e status
```

L'AMF de l'opérateur retient alors `suci-0-{mcc}-{mnc}-0000-1-{key_id}-…` : schéma 1 (profil A), clé {key_id},
et une sortie du schéma à la place du numéro d'abonné. La clé privée de cette instance est sur le cœur caché
seulement (`{hnet}`) ; les clés que le paquet Open5GS livre ne sont pas utilisées.
""",
    "the phone is registered and the operator received its identity "
                                              "concealed with profile A and the right key": "le téléphone est enregistré et l'opérateur a reçu son identité dissimulée avec le profil A et la bonne clé",
}}
