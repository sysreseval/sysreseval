#!/usr/bin/env python3
# switch_probe
# -------------------------------------------------
# Stand-alone layer-2 probe run inside a lab machine by the grader of the switch-security lab
# (lab/sre/_DRAFT_misc/lan-attacks2.py; see the command builders / parsers in lib/switch_security.py).
# Standard library only (AF_PACKET raw sockets): no scapy dependency.
#
# usage: switch_probe.py <urlsafe-base64 of a JSON spec>
#
# The probe machine has an interface on the attacker's collision domain (it crafts the attack
# frame there) and one on the victim's (it sniffs for the marker), so one run on one machine does
# the whole send-and-check, deterministically, on every evaluation pass.  Three modes:
#
#   vlan_hop     — send a frame out `send_iface` with the 802.1Q tag stack `tags` (a list, outer
#                  first; [] = untagged) carrying `marker`, and report whether it reaches
#                  `sniff_iface`.  Untagged (`tags: []`) on a trunk port lands in the port's native
#                  VLAN: it reaches a victim access port only when the native VLAN is that victim's
#                  VLAN (the native-VLAN trap).  A double tag `[outer, inner]` is also supported.
#       {"mode": "vlan_hop", "send_iface": "eth0", "sniff_iface": "eth1", "tags": [],
#        "marker": "SRE-HOP-abcd", "wait": 3.0, "count": 4}
#
#   source_spoof — send two IPv4/UDP frames out `send_iface`: one with the bound (legit) source
#                  IP+MAC, one with a spoofed source IP (and `spoof_mac`), both to `dst`, and
#                  report which of the two markers reaches `sniff_iface`.  IP source guard drops the
#                  spoofed one and keeps the legit one.
#       {"mode": "source_spoof", "send_iface": "eth0", "sniff_iface": "eth1",
#        "legit_ip": "...", "legit_mac": "aa:..", "spoof_ip": "...", "spoof_mac": "aa:..",
#        "dst_ip": "...", "dst_mac": "aa:..", "port": 9999, "marker": "SRE-SRC-abcd",
#        "wait": 3.0, "count": 4}
#
#   bpdu         — send a few superior STP configuration BPDUs out `send_iface` (root id priority
#                  `root_priority` with `root_mac`: an attacker trying to become root).  Reports
#                  what it sent; the grader reads the switch's root afterwards.  With BPDU/root
#                  guard on the edge port the BPDU is ignored and the switch stays root.
#       {"mode": "bpdu", "send_iface": "eth0", "root_priority": 0, "root_mac": "02:00:00:00:00:01",
#        "count": 4, "interval": 0.3}
#
# Always prints one JSON document on stdout and exits 0:
#   {"errors": [...], "result": {...}}
import base64
import json
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_8021Q = 0x8100
LLC_STP = b'\x42\x42\x03'                 # DSAP 0x42, SSAP 0x42, control 0x03 (UI)
STP_MULTICAST = b'\x01\x80\xc2\x00\x00\x00'
DEFAULT_WAIT = 3.0
DEFAULT_COUNT = 4
DEFAULT_INTERVAL = 0.3


def _mac_bytes(mac):
    return bytes(int(x, 16) for x in str(mac).replace('-', ':').split(':'))


def _checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    total = (total >> 16) + (total & 0xffff)
    total += total >> 16
    return (~total) & 0xffff


def _ipv4_udp(src_ip, dst_ip, sport, dport, payload):
    udp_len = 8 + len(payload)
    # UDP with checksum 0 (allowed on IPv4): the lab reads the payload, not the checksum
    udp = struct.pack('!HHHH', sport, dport, udp_len, 0) + payload
    total = 20 + len(udp)
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total, 0x1234, 0, 64, 17, 0,
                         socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    header = header[:10] + struct.pack('!H', _checksum(header)) + header[12:]
    return header + udp


def _tagged(ethertype_inner, vids, src_mac, dst_mac, payload):
    """An Ethernet frame to *dst_mac* carrying one 802.1Q tag per vid in *vids* (outer first),
    then *ethertype_inner* and *payload*."""
    frame = dst_mac + src_mac
    for vid in vids:
        frame += struct.pack('!HH', ETH_P_8021Q, vid & 0x0fff)
    frame += struct.pack('!H', ethertype_inner) + payload
    if len(frame) < 60:
        frame += b'\x00' * (60 - len(frame))
    return frame


def _open(iface, proto=ETH_P_ALL):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
    sock.bind((iface, proto))
    return sock


def _sniff_for(iface, markers, wait):
    """Sniff *iface* for *wait* seconds; return the set of *markers* (bytes) seen in any frame."""
    sock = _open(iface)
    seen = set()
    start = time.monotonic()
    try:
        while True:
            remaining = wait - (time.monotonic() - start)
            if remaining <= 0 or len(seen) == len(markers):
                break
            sock.settimeout(remaining)
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                break
            for marker in markers:
                if marker in frame:
                    seen.add(marker)
    finally:
        sock.close()
    return seen


def _send_then_sniff(send_iface, sniff_iface, frames, markers, wait, count, interval=0.0):
    """Start a sniffer on *sniff_iface*, send each of *frames* *count* times on *send_iface*, and
    return the markers seen.  The sniffer runs in a thread so the send and the capture overlap."""
    import threading
    result = {}

    def sniff():
        result['seen'] = _sniff_for(sniff_iface, markers, wait)

    thread = threading.Thread(target=sniff, daemon=True)
    thread.start()
    time.sleep(0.3)                       # let the sniffer bind before the first frame
    out = _open(send_iface)
    try:
        for _ in range(count):
            for frame in frames:
                out.send(frame)
            if interval:
                time.sleep(interval)
    finally:
        out.close()
    thread.join(wait + 1.0)
    return result.get('seen', set())


def do_vlan_hop(spec, errors):
    send_iface = spec['send_iface']
    sniff_iface = spec['sniff_iface']
    marker = spec['marker'].encode()
    tags = [int(v) for v in spec.get('tags', [])]
    sender = _open(send_iface)
    src_mac = sender.getsockname()[4][:6]
    sender.close()
    dst_mac = b'\xff' * 6                  # broadcast: reaches the victim VLAN if the frame lands in it
    frame = _tagged(ETH_P_IP, tags, src_mac, dst_mac,
                    _ipv4_udp('0.0.0.0', '255.255.255.255', 9998, 9998, marker))
    seen = _send_then_sniff(send_iface, sniff_iface, [frame], [marker],
                            float(spec.get('wait', DEFAULT_WAIT)), int(spec.get('count', DEFAULT_COUNT)))
    return {'tags': tags, 'arrived': marker in seen}


def do_source_spoof(spec, errors):
    send_iface = spec['send_iface']
    sniff_iface = spec['sniff_iface']
    port = int(spec.get('port', 9999))
    legit_marker = (spec['marker'] + '-LEGIT').encode()
    spoof_marker = (spec['marker'] + '-SPOOF').encode()
    dst_mac = _mac_bytes(spec['dst_mac'])
    legit_frame = (dst_mac + _mac_bytes(spec['legit_mac']) + struct.pack('!H', ETH_P_IP)
                   + _ipv4_udp(str(spec['legit_ip']).split('/')[0], str(spec['dst_ip']).split('/')[0],
                               port, port, legit_marker))
    spoof_frame = (dst_mac + _mac_bytes(spec.get('spoof_mac', spec['legit_mac'])) + struct.pack('!H', ETH_P_IP)
                   + _ipv4_udp(str(spec['spoof_ip']).split('/')[0], str(spec['dst_ip']).split('/')[0],
                               port, port, spoof_marker))
    legit_frame += b'\x00' * max(0, 60 - len(legit_frame))
    spoof_frame += b'\x00' * max(0, 60 - len(spoof_frame))
    seen = _send_then_sniff(send_iface, sniff_iface, [legit_frame, spoof_frame],
                            [legit_marker, spoof_marker], float(spec.get('wait', DEFAULT_WAIT)),
                            int(spec.get('count', DEFAULT_COUNT)))
    return {'legit_arrived': legit_marker in seen, 'spoof_arrived': spoof_marker in seen}


def _bpdu(root_priority, root_mac, bridge_mac):
    """A config BPDU (IEEE 802.1D) announcing *root_mac* at *root_priority* as the root."""
    root_id = struct.pack('!H', root_priority & 0xffff) + root_mac
    bridge_id = struct.pack('!H', root_priority & 0xffff) + bridge_mac
    body = struct.pack('!HBB', 0x0000, 0x00, 0x00)       # protocol id, version, config BPDU
    body += struct.pack('!B', 0x00)                      # flags
    body += root_id + struct.pack('!I', 0) + bridge_id   # root, path cost 0, bridge
    body += struct.pack('!H', 0x8001)                    # port id
    body += struct.pack('!HHHH', 0, 20 * 256, 2 * 256, 15 * 256)   # msg age, max age, hello, fwd delay
    return body


def do_bpdu(spec, errors):
    send_iface = spec['send_iface']
    out = _open(send_iface)
    try:
        src_mac = out.getsockname()[4][:6]
        root_mac = _mac_bytes(spec.get('root_mac', '02:00:00:00:00:01'))
        bpdu = _bpdu(int(spec.get('root_priority', 0)), root_mac, src_mac)
        payload = LLC_STP + bpdu
        frame = STP_MULTICAST + src_mac + struct.pack('!H', len(payload)) + payload
        if len(frame) < 60:
            frame += b'\x00' * (60 - len(frame))
        count = int(spec.get('count', DEFAULT_COUNT))
        interval = float(spec.get('interval', DEFAULT_INTERVAL))
        for n in range(count):
            out.send(frame)
            if n + 1 < count:
                time.sleep(interval)
        return {'sent': count, 'root_priority': int(spec.get('root_priority', 0))}
    finally:
        out.close()


MODES = {'vlan_hop': do_vlan_hop, 'source_spoof': do_source_spoof, 'bpdu': do_bpdu}


def main(argv):
    errors, result = [], {}
    try:
        spec = json.loads(base64.urlsafe_b64decode(argv[1]))
        handler = MODES.get(spec.get('mode'))
        if handler is None:
            errors.append(f"unknown mode {spec.get('mode')!r}")
        else:
            result = handler(spec, errors)
    except Exception as e:                 # the grader needs a JSON document whatever happens
        errors.append(f"{type(e).__name__}: {e}")
    print(json.dumps({'errors': errors, 'result': result}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
