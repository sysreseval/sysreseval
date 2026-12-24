"""Helpers of the 5G core lab (lab/sre/_DRAFT_misc/5g-core.py): an Open5GS 5G standalone core, the UERANSIM
gNB / UE simulator, the subscribers of the MongoDB database.

The machines run the image sysreseval/mobile13 (images/mobile13: init13 + Open5GS 2.8.0, MongoDB 9.0 with
mongosh, open5gs-dbctl, UERANSIM 3.4.0 with the units ueransim-gnb / ueransim-ue).  The phones the grader
attaches run lib/fiveg_probe.py, copied to the hidden machines.

Sections: constants; values an instance draws; the YAML writer; the Open5GS configuration files (one function
per network function, ``core_files()`` for a whole core in one machine); the UERANSIM files; the subscribers;
units; command builders and parsers (``nr-cli``, the information pages of the AMF and SMF, the NRF, SCTP);
installers (state side); wrappers (grade side).

Checked live with Open5GS 2.8.0, MongoDB 9.0.9 and UERANSIM 3.4.0 (2026-12-24).
"""
import json
import random
import re
import shlex
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from SRE.lib_sre import Grade0, NetScheme0

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

OPEN5GS_DIR = "/etc/open5gs"
OPEN5GS_LOG_DIR = "/var/log/open5gs"
OPEN5GS_USER = "open5gs"
HNET_DIR = f"{OPEN5GS_DIR}/hnet"
UERANSIM_DIR = "/etc/ueransim"
GNB_CONFIG = f"{UERANSIM_DIR}/gnb.yaml"
UE_CONFIG = f"{UERANSIM_DIR}/ue.yaml"
GNB_UNIT = "ueransim-gnb"
UE_UNIT = "ueransim-ue"
MONGOD_CONF = "/etc/mongod.conf"
TUN_NETDEV = "/etc/systemd/network/99-open5gs.netdev"
TUN_NETWORK = "/etc/systemd/network/99-open5gs.network"
TUN_DEVICE = "ogstun"
PROBE_PATH = "/usr/local/sbin/sre-5g-probe"
PROBE_DIR = "/etc/sre-5g"
SUBSCRIBERS_JS = f"{PROBE_DIR}/subscribers.js"

SBI_PORT = 7777
NGAP_PORT = 38412
GTPU_PORT = 2152
PFCP_PORT = 8805
RLS_PORT = 4997
METRICS_PORT = 9090
MONGO_PORT = 27017
BENCH_PORT = 8080
DN_PORT = 80

# the loopback addresses of the functions, as the packages ship them
LOOPBACK = {"amf": "127.0.0.5", "smf": "127.0.0.4", "upf": "127.0.0.7", "nrf": "127.0.0.10", "ausf": "127.0.0.11",
            "udm": "127.0.0.12", "pcf": "127.0.0.13", "nssf": "127.0.0.14", "bsf": "127.0.0.15",
            "udr": "127.0.0.20", "scp": "127.0.0.200"}
FUNCTIONS = ("nrf", "scp", "amf", "smf", "upf", "ausf", "udm", "udr", "pcf", "nssf", "bsf")
CONTROL_FUNCTIONS = ("nrf", "scp", "amf", "ausf", "udm", "udr", "pcf", "nssf", "bsf")
DEFAULT_PLMN = ("999", "70")          # the PLMN of every file the packages and UERANSIM ship
DEFAULT_KEY = "465B5CE8B199B49FAA5F0A2EE238A6BC"
DEFAULT_OPC = "E8ED289DEBA952E4283B54E88E6183CA"
DEFAULT_DNN = "internet"
DEFAULT_POOL = "10.45.0.0/16"
SECTION = "#####"
MAX_UE = 64                            # the pools of a function of a lab (1024 as shipped)


def unit(function: str, name: str = "") -> str:
    """The systemd unit of a function: ``open5gs-smfd``, or ``open5gs-smfd-<name>`` for a second instance."""
    return f"open5gs-{function}d" + (f"-{name}" if name and name != function else "")


def config_path(name: str) -> str:
    return f"{OPEN5GS_DIR}/{name}.yaml"


def log_path(name: str) -> str:
    return f"{OPEN5GS_LOG_DIR}/{name}.log"


# ---------------------------------------------------------------------------
# values an instance draws
# ---------------------------------------------------------------------------


def random_hex(digits: int, upper: bool = True) -> str:
    text = "".join(random.choice("0123456789abcdef") for _ in range(digits))
    return text.upper() if upper else text


def random_plmn(used: Iterable[Tuple[str, str]] = ()) -> Tuple[str, str]:
    """A test PLMN (MCC 001 or 999, an MNC of two digits), never the default 999/70 nor one of *used*."""
    taken = set(used) | {DEFAULT_PLMN}
    while True:
        plmn = (random.choice(("001", "999")), f"{random.randint(1, 98):02d}")
        if plmn not in taken:
            return plmn


def random_imsi(mcc: str, mnc: str, used: Iterable[str] = ()) -> str:
    taken = set(used)
    while True:
        imsi = f"{mcc}{mnc}{random.randint(0, 10 ** (15 - len(mcc) - len(mnc)) - 1):0{15 - len(mcc) - len(mnc)}d}"
        if imsi not in taken:
            return imsi


def random_sd(used: Iterable[str] = ()) -> str:
    """A slice differentiator, six lower-case hexadecimal digits: never ffffff (no SD), 000000, nor the two
    values a course takes as examples (000001, 000002)."""
    taken = set(used) | {"ffffff", "000000", "000001", "000002"}
    while True:
        sd = random_hex(6, upper=False)
        if sd not in taken:
            return sd


def random_nci(used_gnb_ids: Iterable[int] = (), id_length: int = 32) -> str:
    """An NR cell identity (36 bits) as UERANSIM writes it, whose gNB id is not in *used_gnb_ids*."""
    taken = set(used_gnb_ids)
    while True:
        gnb = random.randint(0x1000, 0xFFFF)
        if gnb not in taken:
            return f"0x{(gnb << (36 - id_length)) | random.randint(1, (1 << (36 - id_length)) - 1):09x}"


def gnb_id(nci: str, id_length: int = 32) -> int:
    return (int(nci, 16) & 0xFFFFFFFFF) >> (36 - id_length)


def gnb_name(mcc: str, mnc: str, nci: str, id_length: int = 32) -> str:
    """The name of a UERANSIM gNB, for ``nr-cli`` and in the NG Setup Request."""
    return f"UERANSIM-gnb-{int(mcc)}-{int(mnc)}-{gnb_id(nci, id_length)}"


def ue_name(imsi: str) -> str:
    return f"imsi-{imsi}"


def opc_from_op(key: str, op: str) -> str:
    """OPc = AES-128(K, OP) xor OP (TS 35.206), in upper-case hexadecimal."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    raw = bytes.fromhex(op)
    encryptor = Cipher(algorithms.AES(bytes.fromhex(key)), modes.ECB()).encryptor()
    block = encryptor.update(raw) + encryptor.finalize()
    return bytes(a ^ b for a, b in zip(block, raw)).hex().upper()


def home_network_key(private_hex: str) -> Tuple[str, str]:
    """(the private key file of the UDM, the public key of the phones) of a profile A (X25519) key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    key = X25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pem, public.hex()


# ---------------------------------------------------------------------------
# the YAML writer
# ---------------------------------------------------------------------------

_BARE = re.compile(r"[A-Za-z0-9_./@+-][A-Za-z0-9_./:@+\[\]-]*\Z")


def _scalar(value, quote: bool) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if not quote and _BARE.match(text) and text not in ("null", "true", "false", "yes", "no", "~"):
        return text
    return "'" + text.replace("'", "''") + "'"


def to_yaml(obj, indent: int = 0, quote: bool = False) -> str:
    """Block-style YAML of dicts, lists and scalars.  *quote*: every string between single quotes (the style of
    the UERANSIM files); else a string is quoted only when it needs it (the style of the Open5GS files, where
    ``mnc: 01`` and ``sd: 000001`` are read as text)."""
    pad = " " * indent
    if isinstance(obj, dict):
        out = []
        for key, value in obj.items():
            if isinstance(value, (dict, list, tuple)) and value:
                out.append(f"{pad}{key}:\n" + to_yaml(value, indent + 2, quote))
            elif isinstance(value, (dict, list, tuple)):
                out.append(f"{pad}{key}: " + ("{}" if isinstance(value, dict) else "[]") + "\n")
            else:
                out.append(f"{pad}{key}: {_scalar(value, quote)}\n")
        return "".join(out)
    if isinstance(obj, (list, tuple)):
        out = []
        for item in obj:
            if isinstance(item, (dict, list, tuple)) and item:
                inner = to_yaml(item, indent + 2, quote).splitlines()
                out.append(f"{pad}- {inner[0].strip()}\n" + "".join(line + "\n" for line in inner[1:]))
            else:
                out.append(f"{pad}- {_scalar(item, quote)}\n")
        return "".join(out)
    return pad + _scalar(obj, quote) + "\n"


# ---------------------------------------------------------------------------
# the Open5GS configuration files
# ---------------------------------------------------------------------------


def plmn_id(mcc: str, mnc: str) -> dict:
    return {"mcc": str(mcc), "mnc": str(mnc)}


def s_nssai(sst: int, sd: Optional[str] = None) -> dict:
    out: dict = {"sst": int(sst)}
    if sd:
        out["sd"] = str(sd).lower()
    return out


def uri(address: str, port: int = SBI_PORT) -> str:
    return f"http://{address}:{port}"


def _head(name: str, max_ue: int) -> dict:
    return {"logger": {"file": {"path": log_path(name)}}, "global": {"max": {"ue": max_ue}}}


def _sbi(addresses: Sequence[str], scp_uri: str = "", nrf_uri: str = "") -> dict:
    out: dict = {"server": [{"address": a, "port": SBI_PORT} for a in addresses]}
    client: dict = {}
    if nrf_uri:
        client["nrf"] = [{"uri": nrf_uri}]
    if scp_uri:
        client["scp"] = [{"uri": scp_uri}]
    if client:
        out["client"] = client
    return out


def _metrics(address: str) -> dict:
    return {"server": [{"address": address, "port": METRICS_PORT}]}


def nrf_config(mcc: str, mnc: str, address: str = LOOPBACK["nrf"], max_ue: int = MAX_UE) -> dict:
    return {**_head("nrf", max_ue), "nrf": {"serving": [{"plmn_id": plmn_id(mcc, mnc)}], "sbi": _sbi([address])}}


def scp_config(addresses: Sequence[str] = (LOOPBACK["scp"],), nrf_uri: str = uri(LOOPBACK["nrf"]),
               max_ue: int = MAX_UE) -> dict:
    """The SCP every function delegates its requests to.  A function of another machine needs only one of its
    *addresses*: the SCP forwards to the functions of its own machine, loopback addresses included."""
    return {**_head("scp", max_ue), "scp": {"sbi": _sbi(list(addresses), nrf_uri=nrf_uri)}}


def amf_config(mcc: str, mnc: str, tacs: Sequence[int], ngap_addresses: Sequence[str],
               slices: Sequence[Tuple[int, Optional[str]]] = ((1, None),), amf_name: str = "open5gs-amf0",
               address: str = LOOPBACK["amf"], scp_uri: str = uri(LOOPBACK["scp"]), max_ue: int = MAX_UE) -> dict:
    plmn = plmn_id(mcc, mnc)
    tac = list(tacs) if len(tacs) > 1 else tacs[0]
    return {**_head("amf", max_ue), "amf": {
        "sbi": _sbi([address], scp_uri),
        "ngap": {"server": [{"address": a} for a in ngap_addresses]},
        "metrics": _metrics(address),
        "guami": [{"plmn_id": plmn, "amf_id": {"region": 2, "set": 1}}],
        "tai": [{"plmn_id": plmn, "tac": tac}],
        "plmn_support": [{"plmn_id": plmn, "s_nssai": [s_nssai(sst, sd) for sst, sd in slices]}],
        "security": {"integrity_order": ["NIA2", "NIA1", "NIA0"], "ciphering_order": ["NEA0", "NEA1", "NEA2"]},
        "network_name": {"full": "Open5GS", "short": "Next"},
        "amf_name": amf_name,
        "time": {"t3512": {"value": 540}},
    }}


def session_entries(sessions: Sequence[tuple]) -> List[dict]:
    """``session:`` of an SMF or a UPF from ``(subnet, gateway, dnn)`` (a dnn left empty: any) or ``(subnet,
    gateway, dnn, range)``: *range* (``10.45.0.2-10.45.0.99``) is what an SMF hands out by itself.  The static
    address of a subscriber must be out of it: an SMF gives a static address without looking whether a phone
    without one holds it already, and its dynamic addresses go round the whole range."""
    out = []
    for subnet, gateway, dnn, *dynamic in sessions:
        entry: dict = {"subnet": str(subnet), "gateway": str(gateway)}
        if dnn:
            entry["dnn"] = dnn
        if dynamic and dynamic[0]:
            entry["range"] = [str(dynamic[0])]
        out.append(entry)
    return out


def smf_info(info: Sequence[Tuple[int, Optional[str], Sequence[str]]]) -> List[dict]:
    """``info:`` of an SMF from ``(sst, sd, dnns)``: what the NRF answers the AMF with."""
    return [{"s_nssai": [{**s_nssai(sst, sd), "dnn": list(dnns)} for sst, sd, dnns in info]}]


def smf_config(sessions: Sequence[Tuple[str, str, str]], upfs: Sequence[Tuple[str, Sequence[str]]],
               info: Optional[Sequence[Tuple[int, Optional[str], Sequence[str]]]] = None, name: str = "smf",
               address: str = LOOPBACK["smf"], sbi_address: str = "", pfcp_address: str = "",
               scp_uri: str = uri(LOOPBACK["scp"]), dns: Sequence[str] = ("9.9.9.9",), mtu: int = 1400,
               max_ue: int = MAX_UE) -> dict:
    """An SMF: *upfs* = ``(PFCP address, dnns)`` (no dnn: any); *address* carries its GTP and metrics sockets,
    and its SBI and PFCP servers unless *sbi_address* / *pfcp_address* name another one."""
    clients = []
    for upf_address, dnns in upfs:
        client: dict = {"address": upf_address}
        if dnns:
            client["dnn"] = list(dnns)
        clients.append(client)
    smf: dict = {
        "sbi": _sbi([sbi_address or address], scp_uri),
        "pfcp": {"server": [{"address": pfcp_address or address}], "client": {"upf": clients}},
        "gtpc": {"server": [{"address": address}]},
        "gtpu": {"server": [{"address": address}]},
        "metrics": _metrics(address),
        "session": session_entries(sessions),
        "dns": list(dns),
        "mtu": mtu,
    }
    if info:
        smf["info"] = smf_info(info)
    return {**_head(name, max_ue), "smf": smf}


def upf_config(sessions: Sequence[Tuple[str, str, str]], gtpu_address: str, pfcp_address: str = LOOPBACK["upf"],
               name: str = "upf", metrics_address: str = LOOPBACK["upf"], max_ue: int = MAX_UE) -> dict:
    return {**_head(name, max_ue), "upf": {
        "pfcp": {"server": [{"address": pfcp_address}]},
        "gtpu": {"server": [{"address": gtpu_address}]},
        "session": session_entries(sessions),
        "metrics": _metrics(metrics_address),
    }}


def _plain(function: str, extra: Optional[dict] = None, scp_uri: str = uri(LOOPBACK["scp"]),
           max_ue: int = MAX_UE, db_uri: str = "") -> dict:
    out: dict = {"db_uri": db_uri} if db_uri else {}
    out.update(_head(function, max_ue))
    out[function] = {**(extra or {}), "sbi": _sbi([LOOPBACK[function]], scp_uri)}
    return out


def udm_config(hnet: Sequence[Tuple[int, int, str]] = ((1, 1, f"{HNET_DIR}/curve25519-1.key"),),
               max_ue: int = MAX_UE) -> dict:
    """*hnet* = ``(key id, scheme, private key file)``: scheme 1 is profile A (X25519), 2 profile B."""
    return _plain("udm", {"hnet": [{"id": i, "scheme": scheme, "key": path} for i, scheme, path in hnet]},
                  max_ue=max_ue)


def nssf_config(slices: Sequence[Tuple[int, Optional[str]]] = ((1, None),), nrf_uri: str = uri(LOOPBACK["nrf"]),
                max_ue: int = MAX_UE) -> dict:
    out = _plain("nssf", max_ue=max_ue)
    out["nssf"]["sbi"]["client"]["nsi"] = [{"uri": nrf_uri, "s_nssai": s_nssai(sst, sd)} for sst, sd in slices]
    return out


def db_uri(address: str = "localhost") -> str:
    return f"mongodb://{address}/open5gs"


def tun_netdev() -> str:
    """The device of the UPF.  It belongs to the user of the UPF: since Linux 6.12 a process without
    CAP_NET_ADMIN no longer attaches to a persistent TUN device that has no owner (the file of the package)."""
    return f"[NetDev]\nName={TUN_DEVICE}\nKind=tun\n\n[Tun]\nUser={OPEN5GS_USER}\nGroup={OPEN5GS_USER}\n"


def tun_network(gateways: Sequence[str]) -> str:
    """systemd-networkd's file of ``ogstun``: one address per pool (``10.45.0.1/16``)."""
    addresses = "".join(f"Address={gateway}\n" for gateway in gateways)
    return f"[Match]\nName={TUN_DEVICE}\n\n[Network]\n{addresses}\n[Link]\nMTUBytes=1400\nRequiredForOnline=false\n"


def gateway_interface(subnet: str, gateway: str) -> str:
    return f"{gateway}/{IPv4Network(str(subnet)).prefixlen}"


def instance_unit(function: str, name: str) -> str:
    """The unit of a second instance of a function, reading ``/etc/open5gs/<name>.yaml``."""
    return (f"[Unit]\nDescription=Open5GS {function.upper()} Daemon ({name})\nAfter=network-online.target\n\n"
            f"[Service]\nType=simple\nUser={OPEN5GS_USER}\nGroup={OPEN5GS_USER}\nRestart=always\n"
            f"ExecStart=/usr/bin/open5gs-{function}d -c {config_path(name)}\nRestartSec=2\n"
            "RestartPreventExitStatus=1\n\n[Install]\nWantedBy=multi-user.target\n")


def mongod_conf(bind: Sequence[str] = ("127.0.0.1",), cache_gb: float = 0.25) -> str:
    return ("storage:\n  dbPath: /var/lib/mongodb\n  wiredTiger:\n    engineConfig:\n"
            f"      cacheSizeGB: {cache_gb}\n"
            "systemLog:\n  destination: file\n  logAppend: true\n  path: /var/log/mongodb/mongod.log\n"
            f"net:\n  port: {MONGO_PORT}\n  bindIp: {','.join(bind)}\n"
            "processManagement:\n  timeZoneInfo: /usr/share/zoneinfo\n")


def core_files(mcc: str, mnc: str, tacs: Sequence[int], ngap_addresses: Sequence[str],
               slices: Sequence[Tuple[int, Optional[str]]], smfs: Sequence[dict], upf: Optional[dict] = None,
               amf_name: str = "open5gs-amf0", database: str = "localhost", scp_addresses: Sequence[str] = (),
               hnet: Optional[Sequence[Tuple[int, int, str]]] = None, max_ue: int = MAX_UE) -> Dict[str, str]:
    """The files of a whole core in one machine: every function on the loopback address of the packages, the
    AMF also on *ngap_addresses*, the SCP also on *scp_addresses*; *smfs* = keyword arguments of
    ``smf_config()`` (a second one has a ``name`` and an ``address`` of its own and gets its unit); *upf* =
    keyword arguments of ``upf_config()`` (None: no user plane in this machine)."""
    docs = {
        "nrf": nrf_config(mcc, mnc, max_ue=max_ue),
        "scp": scp_config([LOOPBACK["scp"], *scp_addresses], max_ue=max_ue),
        "amf": amf_config(mcc, mnc, tacs, [LOOPBACK["amf"], *ngap_addresses], slices, amf_name, max_ue=max_ue),
        "ausf": _plain("ausf", max_ue=max_ue),
        "udm": udm_config(hnet, max_ue=max_ue) if hnet else udm_config(max_ue=max_ue),
        "udr": _plain("udr", max_ue=max_ue, db_uri=db_uri(database)),
        "pcf": _plain("pcf", max_ue=max_ue, db_uri=db_uri(database)),
        "nssf": nssf_config(slices, max_ue=max_ue),
        "bsf": _plain("bsf", max_ue=max_ue),
    }
    docs["pcf"]["pcf"]["metrics"] = _metrics(LOOPBACK["pcf"])
    files = {}
    for smf in smfs:
        name = smf.get("name", "smf")
        docs[name] = smf_config(max_ue=max_ue, **smf)
        if name != "smf":
            files[f"/etc/systemd/system/{unit('smf', name)}.service"] = instance_unit("smf", name)
    if upf is not None:
        docs["upf"] = upf_config(max_ue=max_ue, **upf)
        files[TUN_NETDEV] = tun_netdev()
        files[TUN_NETWORK] = tun_network([gateway_interface(s[0], s[1]) for s in upf["sessions"]])
    files.update({config_path(name): to_yaml(doc) for name, doc in docs.items()})
    return files


def core_units(smfs: Sequence[dict], upf: bool, database: bool) -> List[str]:
    """The units of ``core_files()``, in the order they are started."""
    units = ["mongod"] if database else []
    units += [unit(f) for f in ("nrf", "scp")]
    units += [unit("upf")] if upf else []
    units += [unit(f) for f in ("udr", "udm", "ausf", "pcf", "nssf", "bsf")]
    units += [unit("smf", smf.get("name", "smf")) for smf in smfs]
    return units + [unit("amf")]


# ---------------------------------------------------------------------------
# the UERANSIM files
# ---------------------------------------------------------------------------


def _ue_slice(sst: int, sd: Optional[str]) -> dict:
    out: dict = {"sst": int(sst)}
    if sd:
        out["sd"] = "0x" + str(sd).lower()
    return out


def gnb_config(mcc: str, mnc: str, nci: str, tac: int, link_ip: str, ngap_ip: str, gtp_ip: str,
               amf_addresses: Sequence[str], slices: Sequence[Tuple[int, Optional[str]]] = ((1, None),),
               id_length: int = 32) -> str:
    doc = {"mcc": str(mcc), "mnc": str(mnc), "nci": nci, "idLength": id_length, "tac": int(tac),
           "linkIp": link_ip, "ngapIp": ngap_ip, "gtpIp": gtp_ip,
           "amfConfigs": [{"address": a, "port": NGAP_PORT} for a in amf_addresses],
           "slices": [_ue_slice(sst, sd) for sst, sd in slices],
           "ignoreStreamIds": True}
    return _ueransim_yaml(doc)


def ue_config(imsi: str, mcc: str, mnc: str, key: str, op: str, gnb_search_list: Sequence[str],
              sessions: Sequence[Tuple[str, int, Optional[str]]] = ((DEFAULT_DNN, 1, None),),
              op_type: str = "OPC", nssai: Optional[Sequence[Tuple[int, Optional[str]]]] = None,
              protection_scheme: int = 0, home_public_key: str = "", home_key_id: int = 1,
              routing_indicator: str = "0000") -> str:
    """The file of a UE: *sessions* = ``(dnn, sst, sd)``; *nssai* (default: the slices of the sessions, or
    SST 1) is both its configured and its default NSSAI."""
    slices = list(nssai) if nssai is not None else list(dict.fromkeys((sst, sd) for _, sst, sd in sessions))
    slices = slices or [(1, None)]
    doc = {
        "supi": ue_name(imsi), "mcc": str(mcc), "mnc": str(mnc),
        "protectionScheme": protection_scheme,
        "homeNetworkPublicKey": home_public_key or "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650",
        "homeNetworkPublicKeyId": home_key_id,
        "routingIndicator": routing_indicator,
        "key": key, "op": op, "opType": op_type, "amf": "8000",
        "imei": "356938035643803", "imeiSv": "4370816125816151",
        "tunNetmask": "255.255.255.0",
        "gnbSearchList": list(gnb_search_list),
        "uacAic": {"mps": False, "mcs": False},
        "uacAcc": {"normalClass": 0, "class11": False, "class12": False, "class13": False, "class14": False,
                   "class15": False},
        "sessions": [{"type": "IPv4", "apn": dnn, "slice": _ue_slice(sst, sd)} for dnn, sst, sd in sessions],
        "configured-nssai": [_ue_slice(sst, sd) for sst, sd in slices],
        "default-nssai": [_ue_slice(sst, sd) for sst, sd in slices],
        "integrity": {"IA1": True, "IA2": True, "IA3": True},
        "ciphering": {"EA1": True, "EA2": True, "EA3": True},
        "integrityMaxRate": {"uplink": "full", "downlink": "full"},
    }
    return _ueransim_yaml(doc)


def _unquote_bare(text: str) -> str:
    """Addresses and slice differentiators without quotes, as the files UERANSIM ships write them."""
    return re.sub(r"'(\d+\.\d+\.\d+\.\d+|0x[0-9a-f]{6})'", r"\1", text)


def _ueransim_yaml(doc: dict) -> str:
    return _unquote_bare(to_yaml(doc, quote=True))


# ---------------------------------------------------------------------------
# the subscribers
# ---------------------------------------------------------------------------

AMBR_UNITS = {"bps": 0, "Kbps": 1, "Mbps": 2, "Gbps": 3, "Tbps": 4}
DEFAULT_AMBR = (1, "Gbps")


def _ambr(downlink: Tuple[int, str], uplink: Tuple[int, str]) -> dict:
    return {"downlink": {"value": downlink[0], "unit": AMBR_UNITS[downlink[1]]},
            "uplink": {"value": uplink[0], "unit": AMBR_UNITS[uplink[1]]}}


def subscriber(imsi: str, key: str, opc: Optional[str] = None, op: Optional[str] = None,
               sessions: Sequence[dict] = ()) -> dict:
    """A document of the collection ``subscribers``, as ``open5gs-dbctl`` writes it.  *sessions* = dicts with
    ``dnn``, and optionally ``sst`` (1), ``sd``, ``ipv4`` (a static address), ``ambr`` = (downlink, uplink),
    each a ``(value, unit)``.  The sessions of one slice are grouped; the first slice is the default one."""
    slices: Dict[Tuple[int, Optional[str]], List[dict]] = {}
    for session in sessions:
        entry: dict = {
            "name": session["dnn"], "type": 3,
            "qos": {"index": 9, "arp": {"priority_level": 8, "pre_emption_capability": 1,
                                        "pre_emption_vulnerability": 2}},
            "ambr": _ambr(*session.get("ambr", (DEFAULT_AMBR, DEFAULT_AMBR))),
            "pcc_rule": [],
        }
        if session.get("ipv4"):
            entry["ue"] = {"ipv4": str(session["ipv4"])}
        slices.setdefault((int(session.get("sst", 1)), session.get("sd") or None), []).append(entry)
    slice_docs = []
    for index, ((sst, sd), entries) in enumerate(slices.items()):
        doc: dict = {"sst": sst}
        if sd:
            doc["sd"] = sd
        doc.update({"default_indicator": index == 0, "session": entries})
        slice_docs.append(doc)
    return {
        "schema_version": 1, "imsi": imsi, "msisdn": [], "imeisv": [], "mme_host": [], "mm_realm": [],
        "purge_flag": [], "slice": slice_docs,
        "security": {"k": key, "op": op, "opc": opc, "amf": "8000"},
        "ambr": _ambr(DEFAULT_AMBR, DEFAULT_AMBR),
        "access_restriction_data": 32, "network_access_mode": 0, "subscriber_status": 0,
        "operator_determined_barring": 0, "subscribed_rau_tau_timer": 12, "__v": 0,
    }


def subscribers_js(documents: Sequence[dict]) -> str:
    """The mongosh script that makes the database hold exactly these subscribers again."""
    return ("db.subscribers.deleteMany({});\n"
            f"db.subscribers.insertMany({json.dumps(list(documents), sort_keys=True)});\n"
            "print('subscribers ' + db.subscribers.countDocuments({}));\n")


def load_subscribers_cmd(path: str = SUBSCRIBERS_JS, tries: int = 60) -> str:
    """Wait for the local mongod, then run the script of ``subscribers_js()``."""
    return (f"for i in $(seq {tries}); do mongosh --quiet open5gs {path} 2>/dev/null | grep -q '^subscribers' "
            "&& break; sleep 1; done")


def wait_log_cmd(path: str, pattern: str, restart: str, tries: int = 50) -> str:
    """*restart*, then wait (half a second per try) until the log has a new line with *pattern*: the lines of
    before the restart do not count."""
    return (f"n=$(wc -l < {path} 2>/dev/null || echo 0); {restart}; for i in $(seq {tries}); do "
            f"tail -n +$((n + 1)) {path} 2>/dev/null | grep -q {shlex.quote(pattern)} && break; sleep 0.5; done")


def wait_ue_routes_cmd(count: int = 1, tries: int = 60) -> str:
    """Wait (half a second per try) until the UE of the machine has set *count* sessions up entirely: the
    default route of its table is the last thing ``nr-ue`` does for a session, after the address and the link
    (a route added between the two is refused: the device is still down)."""
    return (f"for i in $(seq {tries}); do [ \"$(ip route show table all 2>/dev/null "
            f"| grep -c '^default dev uesimtun')\" -ge {count} ] && break; sleep 0.5; done")


def wait_registered_cmd(tries: int = 40) -> str:
    """Wait until the first UE of the machine is registered."""
    return (f"for i in $(seq {tries}); do timeout 3 nr-cli \"$(nr-cli --dump 2>/dev/null | head -n 1)\" -e status "
            "2>/dev/null | grep -q 'mm-state: MM-REGISTERED' && break; sleep 0.5; done")


def ping_through_cmd(device: str, target: str, tries: int = 4) -> str:
    """Status 0 when *target* answers a ping sent through the interface *device* (a shell word, a variable for
    instance): the first answer among *tries* single pings is enough, since the downlink half of a PDU session
    is set a moment after the phone has its address."""
    return (f"for i in $(seq {tries}); do ping -c 1 -W 1 -I {device} {target} > /dev/null 2>&1 && break; done")


def wait_gnbs_cmd(count: int, address: str = LOOPBACK["amf"], tries: int = 40) -> str:
    """Wait (a second per try) until the AMF of the machine has accepted *count* gNBs."""
    return (f"for i in $(seq {tries}); do [ \"$(curl -s -m 2 http://{address}:{METRICS_PORT}/gnb-info "
            f"| grep -o gnb_id | wc -l)\" -ge {count} ] && break; sleep 1; done")


def dbctl(command: str, *args) -> str:
    return "open5gs-dbctl " + " ".join([command, *(shlex.quote(str(a)) for a in args)])


# ---------------------------------------------------------------------------
# command builders and parsers
# ---------------------------------------------------------------------------


def sections_cmd(commands: Dict[str, str]) -> str:
    """One shell command printing the output of each of *commands* under a ``##### name`` line."""
    return "; ".join(f"echo '{SECTION} {name}'; ( {command} ) 2>&1" for name, command in commands.items())


def split_sections(output: Optional[str]) -> Dict[str, str]:
    sections: Dict[str, List[str]] = {}
    current = None
    for line in (output or "").splitlines():
        if line.startswith(SECTION + " "):
            current = line[len(SECTION) + 1:].strip()
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return {name: "\n".join(lines) for name, lines in sections.items()}


def nr_cli_cmd(commands: Sequence[str] = ("status",), amf_info: bool = False) -> str:
    """Every command of *commands* asked to every UERANSIM node of the machine, each under ``##### node
    command``; ``##### nodes`` first, with the node names.  *amf_info*: also ``amf-info`` of the AMF of a gNB."""
    asked = " ".join(shlex.quote(c) for c in commands)
    extra = ""
    if amf_info:
        extra = (" for a in $(timeout 3 nr-cli \"$n\" -e amf-list 2>/dev/null | awk '/id:/ {print $NF}'); do "
                 f"echo \"{SECTION} $n amf-info\"; timeout 3 nr-cli \"$n\" -e \"amf-info $a\" 2>&1; done;")
    return (f"echo '{SECTION} nodes'; nr-cli --dump 2>/dev/null; "
            f"for n in $(nr-cli --dump 2>/dev/null); do for c in {asked}; do "
            f"echo \"{SECTION} $n $c\"; timeout 3 nr-cli \"$n\" -e \"$c\" 2>&1; done;{extra} done")


def parse_nr_cli(text: Optional[str]):
    """The answer of an ``nr-cli`` command (indented ``key: value`` lines, ``- `` list items) as dicts, lists
    and strings; ``null`` and an empty value give None."""
    lines = []
    for raw in (text or "").splitlines():
        if raw.strip():
            lines.append((len(raw) - len(raw.lstrip(" ")), raw.strip()))

    def value_of(text_value: str):
        return None if text_value in ("", "null") else text_value

    def block(start: int, indent: int):
        if start < len(lines) and lines[start][1].startswith("- "):
            items, i = [], start
            while i < len(lines) and lines[i][0] == indent and lines[i][1].startswith("- "):
                lines[i] = (indent + 2, lines[i][1][2:].strip())
                item, i = block(i, indent + 2)
                items.append(item)
            return items, i
        result: dict = {}
        i = start
        while i < len(lines) and lines[i][0] == indent and not lines[i][1].startswith("- "):
            key, sep, rest = lines[i][1].partition(":")
            if not sep:
                return lines[i][1], i + 1
            i += 1
            if i < len(lines) and lines[i][0] > indent:
                result[key.strip()], i = block(i, lines[i][0])
            else:
                result[key.strip()] = value_of(rest.strip())
        return result, i

    if not lines:
        return {}
    parsed, _ = block(0, lines[0][0])
    return parsed


def nodes(sections: Dict[str, str], prefix: str = "") -> List[str]:
    return [n for n in sections.get("nodes", "").split() if n.startswith(prefix)]


def node_answer(sections: Dict[str, str], node: str, command: str):
    parsed = parse_nr_cli(sections.get(f"{node} {command}"))
    return parsed if isinstance(parsed, (dict, list)) else {}


def gnb_amf(sections: Dict[str, str], node: str) -> dict:
    """The ``amf-info`` of the AMF a gNB is connected to, {} when it has none.  ``status`` is no proof of it:
    its ``is-ngap-up`` stays true after the AMF went away, while the AMF leaves the list."""
    info = node_answer(sections, node, "amf-info")
    return info if isinstance(info, dict) and info.get("state") == "CONNECTED" else {}


def ngap_address(address: str) -> str:
    return f"{address}:{NGAP_PORT}"


def ue_registered(status: dict) -> bool:
    return str((status or {}).get("mm-state") or "").startswith("MM-REGISTERED")


def _hex_or_int(value) -> Optional[int]:
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def ue_sessions(ps_list) -> List[dict]:
    """The PDU sessions of ``ps-list``: ``{id, active, dnn, sst, sd, address, ambr_up, ambr_down}`` (the rates
    in kbit/s)."""
    out = []
    for key, value in (ps_list.items() if isinstance(ps_list, dict) else []):
        m = re.fullmatch(r"PDU Session\s*(\d+)", key)
        if not m or not isinstance(value, dict):
            continue
        nssai = value.get("s-nssai") if isinstance(value.get("s-nssai"), dict) else {}
        sd = _hex_or_int(nssai.get("sd"))
        ambr = re.fullmatch(r"up\[(\d+)Kb/s\] down\[(\d+)Kb/s\]", str(value.get("ambr") or ""))
        out.append({"id": int(m.group(1)), "active": value.get("state") == "PS-ACTIVE", "dnn": value.get("apn"),
                    "sst": _hex_or_int(nssai.get("sst")), "sd": None if sd is None else f"{sd:06x}",
                    "address": value.get("address"),
                    "ambr_up": int(ambr.group(1)) if ambr else None,
                    "ambr_down": int(ambr.group(2)) if ambr else None})
    return out


def session_of(sessions: Sequence[dict], dnn: str) -> Optional[dict]:
    return next((s for s in sessions if s.get("dnn") == dnn and s.get("active")), None)


def in_pool(address, pool) -> bool:
    try:
        return IPv4Address(str(address)) in IPv4Network(str(pool))
    except ValueError:
        return False


def ambr_kbps(value: int, unit_name: str) -> int:
    return value * 1000 ** AMBR_UNITS[unit_name] // 1000


def parse_json(output: Optional[str]):
    """The first JSON value of *output* that starts a line (None when there is none)."""
    for line in (output or "").splitlines():
        line = line.strip()
        if line[:1] in "{[":
            try:
                return json.loads(line)
            except ValueError:
                continue
    return None


def info_items(output: Optional[str]) -> List[dict]:
    """The items of an information page of the AMF (``/gnb-info``, ``/ue-info``) or the SMF (``/pdu-info``)."""
    parsed = parse_json(output)
    items = parsed.get("items") if isinstance(parsed, dict) else None
    return [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []


def info_cmd(page: str, address: str = LOOPBACK["amf"]) -> str:
    return f"curl -s -m 3 'http://{address}:{METRICS_PORT}/{page}?page_size=100'; echo"


def parse_suci(suci: Optional[str]) -> Optional[dict]:
    """``suci-0-<mcc>-<mnc>-<routing indicator>-<scheme>-<key id>-<output>`` as a dict."""
    m = re.fullmatch(r"suci-0-(\d+)-(\d+)-(\w+)-(\d+)-(\d+)-(\w+)", suci or "")
    if not m:
        return None
    return {"mcc": m.group(1), "mnc": m.group(2), "routing": m.group(3), "scheme": int(m.group(4)),
            "key_id": int(m.group(5)), "output": m.group(6)}


def nrf_cmd(nf_type: str = "SMF", address: str = LOOPBACK["nrf"]) -> str:
    """Every profile of a type the NRF holds, one JSON object per line."""
    base = f"http://{address}:{SBI_PORT}/nnrf-nfm/v1/nf-instances"
    return (f"for u in $(curl -s -m 3 --http2-prior-knowledge '{base}?nf-type={nf_type}' "
            "| grep -o 'nf-instances/[0-9a-f-]*'); do "
            f"curl -s -m 3 --http2-prior-knowledge 'http://{address}:{SBI_PORT}/nnrf-nfm/v1/'$u; echo; done")


def nrf_profiles(output: Optional[str]) -> List[dict]:
    out = []
    for line in (output or "").splitlines():
        try:
            profile = json.loads(line)
        except ValueError:
            continue
        if isinstance(profile, dict) and profile.get("nfInstanceId"):
            out.append(profile)
    return out


def profile_addresses(profile: dict) -> List[str]:
    return [str(a) for a in profile.get("ipv4Addresses") or []]


def profile_smf_info(profile: dict) -> Optional[List[Tuple[int, Optional[str], Tuple[str, ...]]]]:
    """``(sst, sd, dnns)`` of the ``smfInfo`` of a profile, None for an SMF registered without any."""
    info = profile.get("smfInfo")
    if not isinstance(info, dict):
        return None
    out = []
    for item in info.get("sNssaiSmfInfoList") or []:
        nssai = item.get("sNssai") or {}
        dnns = tuple(sorted(str(d.get("dnn")) for d in item.get("dnnSmfInfoList") or []))
        out.append((int(nssai.get("sst", 0)), (str(nssai["sd"]).lower() if nssai.get("sd") else None), dnns))
    return sorted(out, key=lambda e: (e[0], e[1] or "", e[2]))


def parse_sctp(text: Optional[str]) -> List[dict]:
    """The lines of ``/proc/net/sctp/eps`` (listening endpoints) or ``/proc/net/sctp/assocs``:
    ``{lport, rport, local, remote}`` (*rport* None and *remote* empty for an endpoint)."""
    out = []
    lines = (text or "").splitlines()
    if not lines:
        return out
    header = lines[0].split()
    for line in lines[1:]:
        left, sep, right = line.partition("<->")
        fields = left.split()
        try:
            lport = int(fields[header.index("LPORT")])
        except (ValueError, IndexError):
            continue
        if sep:
            rport = int(fields[header.index("RPORT")])
            local = fields[header.index("RPORT") + 1:]
            remote = [a.lstrip("*") for a in right.split() if re.fullmatch(r"\*?[0-9a-fA-F.:]+", a)][:1]
            remote = [a for a in remote if "." in a or ":" in a]
        else:
            rport, local, remote = None, fields[header.index("INODE") + 1:], []
        out.append({"lport": lport, "rport": rport, "local": [a.lstrip("*") for a in local], "remote": remote})
    return out


def parse_udp_listeners(text: Optional[str]) -> List[Tuple[str, int, str]]:
    """``(address, port, program)`` of the lines of ``ss -lunp``."""
    out = []
    for line in (text or "").splitlines():
        m = re.search(r"\s(\S+):(\d+)\s+\S+:\*\s*(?:users:\(\(\"([^\"]+)\")?", line)
        if m:
            out.append((m.group(1).split("%")[0], int(m.group(2)), m.group(3) or ""))
    return out


def parse_units(text: Optional[str], units: Sequence[str]) -> Dict[str, Tuple[str, str]]:
    """``unit -> (active state, enabled state)`` of the output of ``units_cmd()``."""
    out = {}
    lines = (text or "").splitlines()
    for index, name in enumerate(units):
        fields = lines[index].split() if index < len(lines) else []
        out[name] = (fields[0] if fields else "", fields[1] if len(fields) > 1 else "")
    return out


def units_cmd(units: Sequence[str]) -> str:
    return "; ".join(f"echo $(systemctl is-active {u} 2>/dev/null) $(systemctl is-enabled {u} 2>/dev/null)"
                     for u in units)


def interface_addresses(ip_json: Optional[str]) -> Dict[str, List[IPv4Interface]]:
    """``ip -j addr``: device -> its IPv4 interfaces."""
    parsed = parse_json(ip_json)
    out: Dict[str, List[IPv4Interface]] = {}
    for link in parsed if isinstance(parsed, list) else []:
        addresses = []
        for info in link.get("addr_info") or []:
            if info.get("family") == "inet":
                addresses.append(IPv4Interface(f"{info.get('local')}/{info.get('prefixlen')}"))
        out[str(link.get("ifname"))] = addresses
    return out


def device_of(addresses: Dict[str, List[IPv4Interface]], address) -> Optional[str]:
    return next((dev for dev, ifaces in addresses.items() if any(str(i.ip) == str(address) for i in ifaces)), None)


def route_device(route_json: Optional[str]) -> Optional[str]:
    """The device of ``ip -j route get <address>``."""
    parsed = parse_json(route_json)
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        return parsed[0].get("dev")
    return None


# ---------------------------------------------------------------------------
# the probe: phones attached by the grader (lib/fiveg_probe.py)
# ---------------------------------------------------------------------------


def phone(name: str, imsi: str, mcc: str, mnc: str, key: str, op: str, gnb: str,
          sessions: Sequence[Tuple[str, int, Optional[str]]], op_type: str = "OPC",
          checks: Sequence[dict] = ()) -> dict:
    """A phone of the probe: its UERANSIM file and what it does once attached (*checks*: ``ping_check()`` /
    ``http_check()``, each through the session of a DNN)."""
    return {"name": name, "imsi": imsi, "checks": list(checks),
            "config": ue_config(imsi, mcc, mnc, key, op, [gnb], sessions, op_type=op_type)}


def ping_check(dnn: str, target: str) -> dict:
    return {"type": "ping", "dnn": dnn, "target": str(target)}


def http_check(dnn: str, url: str) -> dict:
    return {"type": "http", "dnn": dnn, "url": url}


PHONE_NAME = re.compile(r"[a-z][a-z0-9_]{0,10}\Z")


def probe_spec(phones: Sequence[dict], timeout: int = 8) -> str:
    """The JSON file of the probe.  A phone's name starts the names of its TUN devices (``sim1_0``): at most 11
    characters, and no two phones of one machine with the same name."""
    names = [p["name"] for p in phones]
    bad = [n for n in names if not PHONE_NAME.match(n)] + [n for n in set(names) if names.count(n) > 1]
    if bad:
        raise ValueError(f"phone names of a probe: {sorted(set(bad))}")
    return json.dumps({"timeout": timeout, "phones": list(phones)}, indent=1, sort_keys=True) + "\n"


def probe_cmd(action: str, spec_path: str, *args: str) -> str:
    return " ".join([PROBE_PATH, action, spec_path, *(shlex.quote(a) for a in args)])


def parse_probe(output: Optional[str]) -> Dict[str, dict]:
    """``phone name -> result`` of ``sre-5g-probe attach`` (an empty dict when the probe did not answer)."""
    parsed = parse_json(output)
    phones = parsed.get("phones") if isinstance(parsed, dict) else None
    result = {}
    for name, phone in (phones.items() if isinstance(phones, dict) else ()):
        if isinstance(phone, dict):
            phone = dict(phone)
            for key in ("sessions", "checks"):
                found = phone.get(key)
                phone[key] = [item for item in found if isinstance(item, dict)] if isinstance(found, list) else []
            result[name] = phone
    return result


def probe_unit(description: str, args: str) -> str:
    return (f"[Unit]\nDescription={description}\nAfter=network-online.target\n\n"
            f"[Service]\nType=simple\nExecStart={PROBE_PATH} {args}\nRestart=always\nRestartSec=3\n\n"
            "[Install]\nWantedBy=multi-user.target\n")


# ---------------------------------------------------------------------------
# installers (state side)
# ---------------------------------------------------------------------------


def install_probe(net_scheme: NetScheme0, machine: str, step: int = 1) -> None:
    script = Path(__file__).with_name("fiveg_probe.py").read_text()
    net_scheme.file(machine, PROBE_PATH, script, permissions=0o755, step=step)


def write_files(net_scheme: NetScheme0, machine: str, files: Dict[str, str], step: int = 1) -> None:
    for path, content in files.items():
        net_scheme.file(machine, path, content, step=step)


# ---------------------------------------------------------------------------
# wrappers (grade side)
# ---------------------------------------------------------------------------


def _output(result) -> str:
    """The output of ``Grade0.test()`` (a pair) as text."""
    return str((result[0] if isinstance(result, tuple) else result) or "")


def get_sections(grade: Grade0, machine: str, commands: Dict[str, str], step: int = 1,
                 timeout: int = 20) -> Dict[str, str]:
    return split_sections(_output(grade.test(machine, sections_cmd(commands), step=step, timeout=timeout,
                                             allow_error=True)))


def get_nodes(grade: Grade0, machine: str, commands: Sequence[str] = ("status",), step: int = 1,
              amf_info: bool = False) -> Dict[str, str]:
    return split_sections(_output(grade.test(machine, nr_cli_cmd(commands, amf_info), step=step, timeout=30,
                                             allow_error=True)))


def get_info(grade: Grade0, machine: str, page: str, address: str = LOOPBACK["amf"], step: int = 1) -> List[dict]:
    return info_items(_output(grade.test(machine, info_cmd(page, address), step=step, timeout=10,
                                         allow_error=True)))


def get_probe(grade: Grade0, machine: str, spec_path: str, step: int = 1, timeout: int = 60) -> Dict[str, dict]:
    return parse_probe(_output(grade.test(machine, probe_cmd("attach", spec_path), step=step, timeout=timeout,
                                          allow_error=True)))
