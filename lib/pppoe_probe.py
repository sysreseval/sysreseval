#!/usr/bin/env python3
# pppoe_probe
# -------------------------------------------------
# Stand-alone PPPoE subscriber run inside a lab container (see install_pppoe_probe() /
# pppoe_probe() in lib/isp_access.py).  Standard library only; it drives the pppd, ip, curl, ping
# and iperf3 of the machine, which must be privileged (pppd opens /dev/ppp).
#
# usage: pppoe_probe.py <urlsafe-base64 of a JSON spec>            (the grader)
#        pppoe_probe.py --dial LOGIN PASSWORD [--interface eth0] [--pap]   (a test line)
#
# spec = {"interface": "eth0", "timeout": 12, "settle": 1.5,
#         "dials": [{"id": "good", "user": "alice", "password": "secret", "auth": "chap",
#                    "checks": [{"id": "echo", "type": "http_echo", "host": "192.0.2.10", "port": 80},
#                               {"id": "big", "type": "download", "url": "http://192.0.2.10:8000/big.bin"},
#                               {"id": "ping", "type": "ping", "host": "192.0.2.10"},
#                               {"id": "up", "type": "iperf3", "host": "192.0.2.10", "port": 5201,
#                                "kbit": 20000, "seconds": 3, "omit": 1},
#                               {"id": "down", "type": "iperf3", "host": "192.0.2.10", "port": 5201,
#                                "udp": false, "reverse": true}]},
#                   {"id": "badpw", "user": "alice", "password": "wrong"},
#                   {"id": "pap", "user": "alice", "password": "secret", "auth": "pap"}]}
#
# Every dial is one pppd (kernel-mode PPPoE, `updetach`), all started together, each with its own
# unit and link name; "auth": "chap" refuses PAP (the password never leaves in clear), "pap"
# refuses CHAP, MS-CHAP and EAP.  An iperf3 check is a UDP run offering "kbit" (the rate the other
# end received is the result), or with "udp": false a TCP run; "reverse": the server sends.  Once the dials have ended, the checks of each session that is up
# run one after another through its own ppp interface (a host route with its own metric, the
# programs bound to the device), then every session is hung up and the probe waits for its pppd
# processes to be gone: a session id reused while the old pppd is still closing fails with
# "Failed to connect PPPoE socket: 114".
#
# Always prints one JSON document on stdout and exits 0:
# {"errors": [...], "started": <epoch>, "ended": <epoch>,
#  "dials": {"good": {"rc": 0, "connected": true, "up": true, "auth_failed": false,
#                     "interface": "ppp40", "local": "198.51.100.12", "peer": "198.51.100.1",
#                     "mtu": 1492, "log": [...], "checks": {"echo": {...}, ...}}, ...}}
# "connected": a PPPoE session was opened (an access concentrator answered); "up": IPCP came up;
# "auth_failed": pppd ended with its authentication-failed status.
import base64
import json
import os
import re
import subprocess
import sys
import threading
import time

FIRST_UNIT = 40                       #: the ppp units of the probe: ppp40, ppp41, ...
LINK_PREFIX = 'sreprobe'              #: pid files /run/ppp-sreprobe<unit>.pid
ROUTE_METRIC = 4000                   #: metric of the host routes of the checks, plus the unit
DEFAULT_TIMEOUT = 12.0                #: seconds given to one dial
DEFAULT_SETTLE = 1.5                  #: seconds between the sessions up and the first check
PPPD_AUTH_FAILED = 19                 #: pppd's EXIT_AUTH_TOPEER_FAILED
HANGUP_WAIT = 8.0

CHAP_ONLY = ['refuse-pap']
PAP_ONLY = ['refuse-chap', 'refuse-mschap', 'refuse-mschap-v2', 'refuse-eap']


def pppd_command(interface, user, password, unit, auth='chap'):
    """The pppd command of one dial of the grader."""
    command = ['pppd', 'plugin', 'pppoe.so', str(interface), 'user', str(user), 'password', str(password),
               'noauth', 'nodefaultroute', 'noipdefault', 'noipv6', 'updetach', 'maxfail', '1',
               'unit', str(int(unit)), 'linkname', f'{LINK_PREFIX}{int(unit)}',
               'pppoe-padi-timeout', '2', 'pppoe-padi-attempts', '2']
    return command + (PAP_ONLY if auth == 'pap' else CHAP_ONLY)


def dial_command(interface, user, password, pap=False):
    """The pppd command of a test line: in the foreground, with the default route, until Ctrl-C."""
    command = ['pppd', 'plugin', 'pppoe.so', str(interface), 'user', str(user), 'password', str(password),
               'noauth', 'defaultroute', 'noipdefault', 'noipv6', 'nodetach', 'maxfail', '1', 'hide-password']
    return command + (PAP_ONLY if pap else [])


def _run(command, timeout):
    """(status, output) of *command*; status None when it had to be killed."""
    try:
        done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        return done.returncode, done.stdout.decode(errors='replace')
    except subprocess.TimeoutExpired as e:
        return None, (e.stdout or b'').decode(errors='replace')
    except OSError as e:
        return 127, f"{type(e).__name__}: {e}"


def read_interface(name):
    """{'local', 'peer', 'mtu'} of a ppp interface (None values when it is not there)."""
    info = {'local': None, 'peer': None, 'mtu': None}
    status, out = _run(['ip', '-j', 'addr', 'show', 'dev', name], 5)
    if status != 0:
        return info
    try:
        entries = json.loads(out)
    except ValueError:
        return info
    for entry in entries if isinstance(entries, list) else []:
        info['mtu'] = entry.get('mtu')
        for addr in entry.get('addr_info') or []:
            if addr.get('family') == 'inet':
                info['local'] = addr.get('local')
                info['peer'] = addr.get('address')
    return info


def classify(rc, output):
    """What the status and the messages of one pppd say: connected, up, auth_failed."""
    connected = bool(re.search(r'PPP session is \d+|Connected to [0-9A-Fa-f:]{17}|Connect: ppp\d+', output or ''))
    up = rc == 0
    return {'rc': rc, 'connected': connected or up, 'up': up, 'auth_failed': rc == PPPD_AUTH_FAILED}


def parse_echo(text):
    """The KEY=VALUE lines of the echo server as a dict with lower-case keys."""
    fields = {}
    for line in (text or '').splitlines():
        key, sep, value = line.partition('=')
        if sep and re.fullmatch(r'[A-Z_]+', key.strip()):
            fields[key.strip().lower()] = value.strip()
    return fields


def parse_iperf3(text):
    """{'kbit', 'lost_percent', 'error'} of an ``iperf3 -J`` run: the rate the receiver measured."""
    result = {'kbit': None, 'lost_percent': None, 'error': None}
    try:
        document = json.loads(text)
    except ValueError:
        result['error'] = 'no JSON'
        return result
    if not isinstance(document, dict):
        result['error'] = 'no JSON object'
        return result
    if document.get('error'):
        result['error'] = str(document['error'])
    end = document.get('end') or {}
    received = end.get('sum_received') or end.get('sum') or {}
    if isinstance(received.get('bits_per_second'), (int, float)):
        result['kbit'] = round(received['bits_per_second'] / 1000.0, 1)
    if isinstance(received.get('lost_percent'), (int, float)):
        result['lost_percent'] = round(received['lost_percent'], 2)
    return result


def _host_route(host, interface, unit):
    _run(['ip', 'route', 'replace', f'{host}/32', 'dev', interface, 'metric', str(ROUTE_METRIC + unit)], 5)


def run_check(check, interface, unit):
    """One check through *interface*; a dict with at least 'ok'."""
    kind = check.get('type')
    if kind == 'http_echo':
        host, port = str(check['host']), int(check.get('port', 80))
        _host_route(host, interface, unit)
        status, out = _run(['curl', '-s', '-m', '4', '--interface', interface, f'http://{host}:{port}/'], 8)
        fields = parse_echo(out) if status == 0 else {}
        return {'ok': bool(fields.get('client_ip')), **fields}
    if kind == 'download':
        url = str(check['url'])
        host = re.sub(r'^[a-z]+://', '', url).split('/')[0].rsplit(':', 1)[0]
        _host_route(host, interface, unit)
        limit = int(check.get('timeout', 8))
        status, out = _run(['curl', '-s', '-m', str(limit), '--interface', interface, '-o', '/dev/null',
                            '-w', '%{size_download} %{http_code}', url], limit + 4)
        size, _, code = (out or '').strip().partition(' ')
        return {'ok': status == 0 and code == '200', 'size': int(size) if size.isdigit() else 0, 'code': code}
    if kind == 'ping':
        host = str(check['host'])
        _host_route(host, interface, unit)
        status, _ = _run(['ping', '-n', '-c', '2', '-W', '1', '-I', interface, host], 8)
        return {'ok': status == 0}
    if kind == 'iperf3':
        host, port = str(check['host']), int(check.get('port', 5201))
        seconds, omit = int(check.get('seconds', 3)), int(check.get('omit', 1))
        _host_route(host, interface, unit)
        command = ['iperf3', '-c', host, '-p', str(port), '--bind-dev', interface,
                   '-t', str(seconds), '-O', str(omit), '-J']
        if check.get('udp', True):
            command += ['-u', '-b', f"{int(check['kbit'])}k"]
        if check.get('reverse'):
            command.append('-R')
        status, out = _run(command, seconds + omit + 10)
        result = parse_iperf3(out)
        result['ok'] = status == 0 and result['kbit'] is not None and not result['error']
        return result
    return {'ok': False, 'error': f'unknown check {kind!r}'}


def _pids():
    """The pppd processes of the probe that are alive, by unit, from their pid files."""
    pids = {}
    for name in os.listdir('/run') if os.path.isdir('/run') else []:
        m = re.fullmatch(rf'ppp-{LINK_PREFIX}(\d+)\.pid', name)
        if not m:
            continue
        try:
            with open(os.path.join('/run', name)) as f:
                pid = int(f.readline().strip())
            with open(f'/proc/{pid}/comm') as f:
                if f.read().strip() == 'pppd':
                    pids[int(m.group(1))] = pid
        except (OSError, ValueError):
            continue
    return pids


def hang_up(wait=HANGUP_WAIT):
    """End every session of the probe and wait until its pppd processes are gone."""
    for pid in _pids().values():
        try:
            os.kill(pid, 15)
        except OSError:
            pass
    deadline = time.monotonic() + wait
    while _pids() and time.monotonic() < deadline:
        time.sleep(0.2)
    for pid in _pids().values():
        try:
            os.kill(pid, 9)
        except OSError:
            pass
    return not _pids()


def run_spec(spec):
    errors, results = [], {}
    interface = str(spec.get('interface', 'eth0'))
    timeout = float(spec.get('timeout', DEFAULT_TIMEOUT))
    dials = [d for d in spec.get('dials', []) if isinstance(d, dict)]
    if not hang_up():
        errors.append('a pppd of an earlier run did not end')
    started = time.time()
    outputs = {}

    def dial(index, entry):
        unit = FIRST_UNIT + index
        outputs[index] = _run(pppd_command(interface, entry.get('user', ''), entry.get('password', ''), unit,
                                           entry.get('auth', 'chap')), timeout)

    threads = [threading.Thread(target=dial, args=(i, d), daemon=True) for i, d in enumerate(dials)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 5)
    up = []
    for index, entry in enumerate(dials):
        rc, output = outputs.get(index, (None, ''))
        unit = FIRST_UNIT + index
        result = classify(rc, output)
        result['interface'] = f'ppp{unit}'
        result['log'] = [line for line in output.splitlines() if line.strip()][-12:]
        result.update(read_interface(result['interface']) if result['up'] else
                      {'local': None, 'peer': None, 'mtu': None})
        result['checks'] = {}
        results[str(entry.get('id', index))] = result
        if result['up']:
            up.append((entry, unit, result))
    if any(entry.get('checks') for entry, _, _ in up):
        time.sleep(float(spec.get('settle', DEFAULT_SETTLE)))
    for entry, unit, result in up:
        for n, check in enumerate(entry.get('checks') or []):
            try:
                result['checks'][str(check.get('id', n))] = run_check(check, result['interface'], unit)
            except Exception as e:  # one broken check must not lose the others
                result['checks'][str(check.get('id', n))] = {'ok': False, 'error': f'{type(e).__name__}: {e}'}
    if not hang_up():
        errors.append('a pppd did not end')
    return {'errors': errors, 'started': round(started, 3), 'ended': round(time.time(), 3), 'dials': results}


def main(argv):
    if len(argv) >= 2 and argv[1] == '--dial':
        args, interface, pap, rest = [], 'eth0', False, list(argv[2:])
        while rest:
            word = rest.pop(0)
            if word == '--pap':
                pap = True
            elif word == '--interface' and rest:
                interface = rest.pop(0)
            else:
                args.append(word)
        if len(args) != 2 or any(a.startswith('--') for a in args):
            print('usage: dial LOGIN PASSWORD [--interface eth0] [--pap]', file=sys.stderr)
            return 2
        print(f'PPPoE session of {args[0]} on {interface}: Ctrl-C to hang up', flush=True)
        os.execvp('pppd', dial_command(interface, args[0], args[1], pap=pap))
    try:
        spec = json.loads(base64.urlsafe_b64decode(argv[1]))
        document = run_spec(spec)
    except Exception as e:  # the grader needs a JSON document whatever happens
        document = {'errors': [f'{type(e).__name__}: {e}'], 'started': None, 'ended': None, 'dials': {}}
    print(json.dumps(document, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
