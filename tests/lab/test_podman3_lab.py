"""The Podman 3 lab (lab/sre/_DRAFT_misc/podman3.py) without Docker.

The part-independence tests feed **synthetic** command outputs: for a set of solved parts,
:func:`_synthetic` returns, for every command the grader registers, what root's store of host1, its files
and units, dev's store and units, the registry, host2 and client would give, in the formats of the real
outputs (tests/mock_data/podman_helpers/). With those it checks offline that each part alone gives its
points and everything but it gives the total minus its points, that an untouched project scores 0 and that
a solved one reaches the maximum. ``TestReplay`` replays real evaluations recorded in
tests/mock_data/podman3/ by live_review.py.
"""
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import podman_helpers as ph  # noqa: E402
import uml  # noqa: E402
from guest_helpers import done, graded, plain  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'podman3.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'podman3'

POINTS = {'part1': 14, 'part2': 16, 'part3': 14, 'part4': 12, 'part5': 16, 'part6': 14, 'part7': 14,
          'bonus': 6}
BONUS_PARTS = ('bonus',)
NON_BONUS_TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)   # 100
BONUS_TOTAL = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6
STATES = {p: f'solve_{p}' for p in POINTS}
GUESTS = {'host1', 'host2', 'registry'}
RESTARTS = {'restart_host1': 'host1', 'restart_host2': 'host2'}

# the users of init13 (no drawn name may be one of them)
INIT13_USERS = {'root', 'etudiant', 'student', 'admin', 'nobody', 'tcpdump'}
# the subordinate ranges the users of init13 already have
INIT13_RANGES = [(100000, 65536), (165536, 65536), (231072, 65536)]


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('podman3_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _done(ops, machine=None):
    return done([op for (s, m), op_list in ops.items() for op in op_list if machine is None or m == machine])


def _cmds(ops, machine=None):
    """The commands of a machine, or of its guest when it has one."""
    return _done(ops, machine)[0]


def _files(ops, machine=None):
    return {path: content for path, (content, _mode, _owner) in _done(ops, machine)[1].items()}


def _simulate(lab, data, outputs, answer_states=(), answers=None):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code); the forms
    get the cheat answers of *answer_states*, then *answers* ({hash: value as stored})."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            merged = {}
            for state in answer_states:
                merged.update(grade.get_cheat_answers(state) or {})
            merged.update(answers or {})
            grade._answers = merged
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, graded(key[0]), s)
        step += 1
    return grade


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# synthetic outputs, in the formats of the real ones
# ---------------------------------------------------------------------------

DEV_UID = 1003


def _hex(seed: str) -> str:
    import hashlib
    return hashlib.sha256(seed.encode()).hexdigest()


def _container(name, *, unit=None, ports=None, labels=None, networks=(), mounts=(), create=(), health='',
               check=None, on_failure='none', image=None, pod=''):
    all_labels = dict(labels or {})
    if unit:
        all_labels['PODMAN_SYSTEMD_UNIT'] = unit
    return {"Id": _hex('c' + name), "Name": name, "Image": image or _hex('i' + name), "ImageName": "", "Pod": pod,
            "IsInfra": False, "Pid": 100 + len(name), "Status": "running", "Running": True, "Health": health,
            "Config": {"Env": [], "Labels": all_labels, "CreateCommand": list(create), "Healthcheck": check,
                       "HealthcheckOnFailureAction": on_failure},
            "HostConfig": {"PortBindings": ports or {}, "RestartPolicy": {"Name": ""}},
            "Mounts": list(mounts), "Networks": {n: {"IPAddress": "10.1.1.2"} for n in networks},
            "Ports": ports or {}}


def _ports(container_port, host_port):
    return {f"{container_port}/tcp": [{"HostIp": "0.0.0.0", "HostPort": str(host_port)}]}


def _snapshot(containers=(), pods=(), networks=()):
    lines = ["=== containers"] + [json.dumps(c) for c in containers]
    lines += ["=== pods"] + [json.dumps(p) for p in pods]
    lines += ["=== networks"] + [json.dumps(n) for n in networks]
    lines += ["=== volumes", "=== images", "=== secrets", "=== registries", "{}", "=== procs", "=== end"]
    return "\n".join(lines) + "\n"


def _unit(source, wanted_by='', restart='no', requires='', after='', state='active'):
    return {"ActiveState": state, "SourcePath": source, "FragmentPath": "/run/systemd/generator/x.service",
            "Restart": restart, "WantedBy": wanted_by, "Requires": requires, "After": after, "Type": "notify"}


def _page(body):
    return f"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n{body}\n\n===SRE_META 1.1 0.002\n===SRE_CODE 200"


_REFUSED = "curl: (7) Failed to connect\n\n===SRE_META 0 0.001\n===SRE_CODE 000"


def _synthetic(lab, data, solved):
    """An outputs(machine, command, step) for the set *solved* of solved parts (part1..part7, bonus)."""
    d = data
    q = lab.QUADLET_DIR
    v1_cfg, v2_cfg = _hex('v1'), _hex('v2')

    def root_state():
        containers, pods, networks, units = [], [], [], {}
        if 'part1' in solved:
            containers.append(_container(f"systemd-{d.web_unit}", unit=f"{d.web_unit}.service",
                                         ports=_ports(80, d.web_port)))
            units[f"{d.web_unit}.service"] = _unit(f"{q}/{d.web_unit}.container", "multi-user.target", "always")
        if 'part2' in solved:
            s = d.stack
            containers.append(_container(f"{s}-cache", unit=f"{s}-cache.service", networks=[f"systemd-{s}"],
                                         mounts=[{"Type": "volume", "Name": f"systemd-{s}-data", "Destination": "/data"}]))
            containers.append(_container(f"{s}-web", unit=f"{s}-web.service", networks=[f"systemd-{s}"],
                                         ports=_ports(8080, d.stack_port)))
            networks.append({"name": f"systemd-{s}", "subnets": [{"subnet": str(d.nets.stack), "gateway": "x"}]})
            units[f"{s}-cache.service"] = _unit(f"{q}/{s}-cache.container")
            units[f"{s}-web.service"] = _unit(f"{q}/{s}-web.container", requires=f"{s}-cache.service x.service",
                                              after=f"{s}-cache.service y.target")
        if 'part4' in solved:
            containers.append(_container(
                f"systemd-{d.health_unit}", unit=f"{d.health_unit}.service", ports=_ports(8080, d.health_port),
                health="healthy", on_failure="kill", create=["podman", "run", "--sdnotify=healthy", "-d"],
                check={"Test": ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1:8080/health"],
                       "Interval": d.health_interval * 10 ** 9, "Retries": d.health_retries}))
            units[f"{d.health_unit}.service"] = _unit(f"{q}/{d.health_unit}.container", restart="on-failure")
        if 'part5' in solved:
            containers.append(_container(f"systemd-{d.auto_unit}", unit=f"{d.auto_unit}.service", image=v2_cfg,
                                         labels={"io.containers.autoupdate": "registry"},
                                         ports=_ports(8080, d.auto_port)))
            units[f"{d.auto_unit}.service"] = _unit(f"{q}/{d.auto_unit}.container", "multi-user.target")
            units["podman-auto-update.timer"] = {"UnitFileState": "enabled", "ActiveState": "active"}
        if 'part6' in solved:
            containers.append(_container(f"{d.kube}-app", pod=_hex('pod')))
            pods.append({"Name": d.kube, "Id": _hex('pod'), "State": "Running", "Containers": []})
            units[f"{d.kube}.service"] = _unit(f"{q}/{d.kube}.kube", "multi-user.target")
        if 'part7' in solved:
            containers.append(_container(f"{d.project}-web-1", labels={"com.docker.compose.project": d.project},
                                         ports=_ports(80, d.project_port)))
            containers.append(_container(d.remote, create=["podman", "--connection", d.connection, "run", "-d"]))
            units["podman.socket"] = {"ActiveState": "active", "UnitFileState": "enabled"}
        if 'bonus' in solved:
            containers.append(_container(f"systemd-{d.secret_unit}", unit=f"{d.secret_unit}.service"))
        return _snapshot(containers, pods, networks), units

    def dev_snapshot():
        if 'part3' not in solved:
            return ph.NO_SESSION + "\n"
        blog = _container(f"systemd-{d.dev_unit}", unit=f"{d.dev_unit}.service", ports=_ports(80, d.dev_port))
        return _snapshot([blog])

    def units_out(units, names):
        out = []
        for name in names:
            out.append(f"=== unit {name}")
            out += [f"{k}={v}" for k, v in (units.get(name) or {"ActiveState": "inactive", "LoadState": "not-found"}).items()]
        return "\n".join(out) + "\n"

    def outputs(machine, command, step):
        snap, units = root_state()
        if machine == "host1":
            if "=== containers" in command:
                return (dev_snapshot() if f"runuser -u {d.dev} " in command else snap), 0
            if "=== unit " in command:
                names = re.findall(r"=== unit ([\w.@-]+)", command)
                if f"runuser -u {d.dev} " in command:
                    if 'part3' not in solved:
                        return ph.NO_SESSION + "\n", 0
                    return units_out({f"{d.dev_unit}.service": _unit(
                        f"/home/{d.dev}/{lab.USER_QUADLET}/{d.dev_unit}.container", "default.target")}, names), 0
                return units_out(units, names), 0
            if "=== probe " in command:
                blocks = {"secrets": d.secret_name if 'bonus' in solved else "",
                          "noauth": "NOAUTH Authentication required." if 'bonus' in solved else "Error: no container",
                          "auth": "PONG" if 'bonus' in solved else "Error: no container"}
                return "".join(f"=== probe {k}\n{v}\n" for k, v in blocks.items()), 0
            if "=== file " in command or "=== missing" in command:
                out = f"=== file {lab.LINGER_DIR}/other\n\n"
                if 'part3' in solved:
                    out += f"=== file {lab.LINGER_DIR}/{d.dev}\n\n"
                return out, 0
        if machine == "registry" and "=== registry" in command:
            version, cfg = (d.version2, v2_cfg) if 'part5' in solved else (d.version1, v1_cfg)
            line = {"ref": f"{d.app_repo}:{d.channel}", "digest": "sha256:" + _hex('m' + version),
                    "config_digest": "sha256:" + cfg, "config": {"Env": [f"APP_VERSION={version}"]}}
            return f"=== registry\n{json.dumps(line)}\n=== end\n", 0
        if machine == "host2":
            if 'part7' in solved:
                return (f"=== file {lab.CONNECTIONS}\n" + json.dumps({"Connection": {"Default": d.connection,
                        "Connections": {d.connection: {"URI": "ssh://root@host1:22/run/podman/podman.sock"}}}}) + "\n"), 0
            return f"=== missing {lab.CONNECTIONS}\n", 0
        if machine == "client" and "curl" in command:
            port = int(re.search(r"http://host1:(\d+)/", command).group(1))
            pages = {}
            if 'part1' in solved:
                pages[d.web_port] = d.web_token
            if 'part2' in solved:
                pages[d.stack_port] = json.dumps({"store": "redis"})
            if 'part3' in solved:
                pages[d.dev_port] = d.dev_token
            if 'part4' in solved:
                pages[d.health_port] = json.dumps({"store": "memory"})
            if 'part5' in solved:
                pages[d.auto_port] = json.dumps({"version": d.version2})
            if 'part6' in solved:
                pages[d.kube_port] = json.dumps({"color": d.color})
            if 'part7' in solved:
                pages[d.project_port] = "<title>Welcome to nginx!</title>"
            return (_page(pages[port]), 0) if port in pages else (_REFUSED, 7)
        return "", 1

    return outputs


def _solve(lab, data, parts):
    return _simulate(lab, data, _synthetic(lab, data, set(parts)), answer_states=tuple(STATES[p] for p in parts))


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        for name in ('registry_port', 'dev', 'dev_start', 'version1', 'version2', 'color', 'secret', 'ssh_public'):
            assert getattr(again, name) == getattr(data, name)
        assert str(again.nets.stack) == str(data.nets.stack)

    def test_draws(self, lab):
        for _ in range(300):
            d = lab.Data.generate()
            ports = [d.web_port, d.stack_port, d.dev_port, d.health_port, d.auto_port, d.kube_port, d.project_port]
            assert len(set(ports)) == 7 and all(8100 <= p <= 8999 for p in ports)
            assert 5100 <= d.registry_port <= 5999
            assert d.version1 != d.version2 and d.version1.split('.')[0] == d.version2.split('.')[0]
            assert d.dev not in INIT13_USERS and all(d.dev_start >= s + c for s, c in INIT13_RANGES)
            units = [d.web_unit, d.stack, d.dev_unit, d.health_unit, d.auto_unit, d.kube, d.secret_unit]
            assert len(set(units)) == 7
            assert 6 <= d.health_interval <= 15 and 2 <= d.health_retries <= 5
            assert d.secret.isalnum() and len(d.secret) >= 12
            assert not d.nets.stack.overlaps(lab.IPv4Network('10.88.0.0/15'))

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        assert (a.web_token, a.secret, a.color, a.ssh_public) != (b.web_token, b.secret, b.color, b.ssh_public)


# ---------------------------------------------------------------------------
# the course
# ---------------------------------------------------------------------------


class TestCourse:
    def test_course_is_generic(self, lab, tmp_pub_dir):
        a = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        b = lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name())
        assert str(a.informations) == str(b.informations)

    def test_course_examples_outside_the_draws(self, lab, ns):
        course = str(ns.informations)
        for port in re.findall(r'\b(\d{4}):\d+', course):
            assert not 8100 <= int(port) <= 8999


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestInitial:
    def test_given(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'host1')
        assert f'location = "{data.registry}"' in files['/etc/containers/registries.conf.d/50-lab-registry.conf']
        assert f"ENV APP_VERSION={data.version1}" in files[f"{lab.APP_DIR}/Containerfile"]
        assert f'"{data.project_port}:80"' in files[f"/root/{data.project}/compose.yaml"]
        assert files['/root/.ssh/authorized_keys'] == data.ssh_public
        assert _files(ops, 'host2')[lab.SSH_KEY] == data.ssh_private
        reg = _files(ops, 'registry')
        assert f"PublishPort={data.registry_port}:5000" in reg['/etc/containers/systemd/registry.container']
        assert any(f"localhost:{data.registry_port}/{data.app_repo}:{data.channel}" in c for c in _cmds(ops, 'registry'))
        cmds = _cmds(ops, 'host1')
        assert any(f"--add-subuids {ph.subid_range(data.dev_start)}" in c for c in cmds)
        assert not any('enable-linger' in c for c in cmds)      # part 3

    def test_a_default_route_everywhere(self, lab, ns, data):
        gateway = str(list(data.nets.lan.hosts())[0])
        for m in lab.MACHINES:
            assert ns.net_config[m][0][1][0][1] == lab.IPv4Network("0.0.0.0/0").network_address.__class__(gateway)

    def test_no_quadlet_file_given(self, lab, ns):
        ops = _state_ops(ns, 'initial')
        assert not [p for p in _files(ops, 'host1') if p.startswith(lab.QUADLET_DIR)]


SOLVE_MACHINES = {f'solve_{p}': {'host1'} for p in POINTS}
SOLVE_MACHINES['solve_part7'] = {'host1', 'host2'}
SOLVE_MACHINES['final'] = {'host1', 'host2'}


class TestStates:
    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_machines(self, ns, state):
        assert {m for (_s, m) in _state_ops(ns, state)} == SOLVE_MACHINES[state]

    def test_host2_after_host1(self, ns):
        """host2's podman --connection after host1's socket: one step later (the machines of a step run at once)."""
        ops = _state_ops(ns, 'final')
        assert {s for (s, m) in ops if m == 'host2'} == {2}
        assert any('podman.socket' in c for (s, m), op_list in ops.items() if m == 'host1' and s == 1
                   for c in op_list if isinstance(c, str))

    def test_solutions(self, lab, ns, data):
        files1 = _files(_state_ops(ns, 'solve_part1'))
        assert 'WantedBy=multi-user.target' in files1[f"{lab.QUADLET_DIR}/{data.web_unit}.container"]
        files2 = _files(_state_ops(ns, 'solve_part2'))
        assert f"Subnet={data.nets.stack}" in files2[f"{lab.QUADLET_DIR}/{data.stack}.network"]
        assert f"Requires={data.stack}-cache.service" in files2[f"{lab.QUADLET_DIR}/{data.stack}-web.container"]
        part3 = _cmds(_state_ops(ns, 'solve_part3'))
        assert any(f"loginctl enable-linger {data.dev}" in c for c in part3)
        assert any(f"runuser -l {data.dev} -c" in c and 'systemctl --user start' in c for c in part3)
        health = _files(_state_ops(ns, 'solve_part4'))[f"{lab.QUADLET_DIR}/{data.health_unit}.container"]
        assert f"HealthInterval={data.health_interval}s" in health and 'Notify=healthy' in health
        part5 = _cmds(_state_ops(ns, 'solve_part5'))
        assert any(f"APP_VERSION={data.version2}" in c for c in part5) and 'podman auto-update' in part5
        files6 = _files(_state_ops(ns, 'solve_part6'))
        assert f"APP_COLOR: {data.color}" in files6[f"{lab.QUADLET_DIR}/{data.kube}.yaml"]
        assert any(f"--connection {data.connection} run" in c for c in _cmds(_state_ops(ns, 'solve_part7'), 'host2'))
        bonus = _files(_state_ops(ns, 'solve_bonus'))[f"{lab.QUADLET_DIR}/{data.secret_unit}.container"]
        assert f"Secret={data.secret_name},type=env,target=REDIS_PASSWORD" in bonus and data.secret not in bonus

    def test_final_is_every_part(self, ns):
        final = _cmds(_state_ops(ns, 'final'))
        parts = [c for p in POINTS for c in _cmds(_state_ops(ns, f'solve_{p}'))]
        assert sorted(final) == sorted(parts)


class TestGuests:
    """The machines with a kernel of their own (lib/uml.py): the terminal and every command go into the guest."""

    def test_no_privileged_machine_every_engine(self, lab):
        assert not hasattr(lab, 'container_engines')
        specs = lab.NetScheme._machine_specs
        assert {m for m, spec in specs.items() if spec.get('shell') == uml.GUEST_SHELL} == GUESTS
        for name, spec in specs.items():
            assert not spec.get('privileged') and 'entrypoint' not in spec, name
        assert {specs[m]['image'] for m in GUESTS} == {ph.PODMAN_HOST['image']}

    def test_nothing_is_written_on_the_machine_of_a_guest(self, ns):
        """The students are in the guest: a file of the machine would never be seen by them."""
        for state in ['initial', 'restore_images', *RESTARTS, *SOLVE_MACHINES]:
            for (_step, machine), ops in _state_ops(ns, state).items():
                for op in ops if machine in GUESTS else ():
                    written = getattr(op, 'filename', None)
                    assert written in (None, uml.TOOL_PATH, uml.SHELL_PATH, uml.CONF_PATH), (state, machine)
                    assert written or uml.TOOL_PATH in op, (state, machine, op)

    @pytest.mark.parametrize('machine', sorted(GUESTS))
    def test_the_network_and_the_disks_of_a_guest(self, lab, ns, data, machine):
        commands, files = _done(_state_ops(ns, 'initial'), machine)
        assert any(f'{uml.TOOL_PATH} start' in c for c in commands)
        assert any(f"Address={getattr(data.ips, machine)}" in text for text, *_ in files.values())
        routes = [text for text, *_ in files.values() if 'Gateway=' in text]
        assert len(routes) == 1 and f"Gateway={list(data.nets.lan.hosts())[0]}" in routes[0]
        for m in lab.MACHINES:
            assert f"{data.ip(m)} {m}" in files['/etc/hosts'][0]
        script = '\n'.join(commands)
        for disk, place in (('b', '/home'), ('c', '/var/lib/containers')):
            assert f"echo '/dev/ubd{disk} {place} ext4 defaults 0 2' >> /etc/fstab" in script
            assert f"mount {place}" in commands

    def test_the_commands_of_the_grader_start_in_a_directory_of_everybody(self, lab, data, tmp_pub_dir):
        """A rootless user may not go to /root, where a command of a guest starts."""
        grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
        grade.grade()
        for (machine, _step), commands in grade.get_tests().items():
            for command, timeout in commands:
                if machine in GUESTS:
                    assert plain(command).startswith('cd /; ') and timeout >= uml.TEST_TIMEOUT
                else:
                    assert uml.TOOL_PATH not in command


class TestRestart:
    @pytest.mark.parametrize('state', sorted(RESTARTS))
    def test_the_host_is_what_it_was(self, lab, ns, state):
        """Allowed to the students: the guest thrown away, then what ``initial`` did to this host and nothing else."""
        assert lab.NetScheme.is_state_user_allowed(state)
        machine = RESTARTS[state]
        ops = _state_ops(ns, state)
        assert {m for (_s, m) in ops} == {machine}
        again, first = _done(ops), _done(_state_ops(ns, 'initial'), machine)
        assert again[1] == first[1]
        reset = [c for c in again[0] if c.startswith(f'{uml.TOOL_PATH} reset')]
        assert len(reset) == 1 and not any('reset' in c for c in first[0])
        assert [c for c in again[0] if c not in reset] == first[0]

    def test_the_students_know_it(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        session = grade.get_questions_ordered()[0].description
        for language in ('en', 'fr'):
            for state in RESTARTS:
                assert f'*{state}*' in session.resolve(language)


# ---------------------------------------------------------------------------
# the grade
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        parts = {}
        for e in grade.get_grade_list():
            parts.setdefault(str(e.grade_part), [0, set()])
            parts[str(e.grade_part)][0] += e.max_grade
            parts[str(e.grade_part)][1].add(bool(e.bonus))
        assert {p: v[0] for p, v in parts.items()} == POINTS
        assert all(v[1] == {p in BONUS_PARTS} for p, v in parts.items())

    def test_nothing_scores_zero(self, lab, data, tmp_pub_dir):
        assert _totals(_simulate(lab, data, _nothing)) == (0, 0)

    def test_untouched_scores_zero(self, lab, data, tmp_pub_dir):
        assert _totals(_simulate(lab, data, _synthetic(lab, data, set()))) == (0, 0)

    def test_final_reaches_the_maximum(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _synthetic(lab, data, set(POINTS)), answer_states=('final',))
        assert _lost(grade) == set()
        assert _totals(grade) == (NON_BONUS_TOTAL, BONUS_TOTAL)

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_each_part_alone(self, lab, data, part, tmp_pub_dir):
        want = (POINTS[part], 0) if part not in BONUS_PARTS else (0, POINTS[part])
        assert _totals(_solve(lab, data, {part})) == want

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_everything_but_one_part(self, lab, data, part, tmp_pub_dir):
        grade = _solve(lab, data, set(POINTS) - {part})
        non_bonus = NON_BONUS_TOTAL - (POINTS[part] if part not in BONUS_PARTS else 0)
        bonus = BONUS_TOTAL - (POINTS[part] if part in BONUS_PARTS else 0)
        assert _totals(grade) == (non_bonus, bonus)

    def test_a_container_run_by_hand_is_no_unit(self, lab, data, tmp_pub_dir):
        """The page answered by a container started with podman run (no unit): part 1 gives the page only
        with its unit."""
        outputs = _synthetic(lab, data, set())

        def by_hand(machine, command, step):
            if machine == 'client' and f":{data.web_port}/" in command:
                return _page(data.web_token), 0
            return outputs(machine, command, step)

        assert _totals(_simulate(lab, data, by_hand)) == (0, 0)

    def test_every_question_has_its_own_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 9


# ---------------------------------------------------------------------------
# replay of real evaluations (recorded on a test host by live_review.py)
# ---------------------------------------------------------------------------


def _replay(lab, kind):
    captured = json.loads((MOCK / f'{kind}.json').read_text())
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"
    data = lab.Data.from_json(json.dumps(stored))

    outputs = {key: {graded(command): tuple(result) for command, result in commands.items()}
               for key, commands in captured['outputs'].items()}

    def output(machine, command, step):
        return outputs[f"{machine} {step}"][command]

    return data, output, captured


@pytest.mark.skipif(not (MOCK / 'untouched.json').exists(), reason='no live captures in tests/mock_data/podman3/ yet')
class TestReplay:
    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = _replay(lab, 'untouched')
        assert _totals(_simulate(lab, data, output)) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = _replay(lab, 'final')
        grade = _simulate(lab, data, output, answer_states=('final',))
        assert _lost(grade) == set()
        assert _totals(grade) == (NON_BONUS_TOTAL, BONUS_TOTAL) == tuple(captured['total'])

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_each_solve_state(self, lab, part, tmp_pub_dir):
        path = MOCK / f'solve_{part}.json'
        if not path.exists():
            pytest.skip(f'no capture of solve_{part}')
        data, output, captured = _replay(lab, f'solve_{part}')
        want = (POINTS[part], 0) if part not in BONUS_PARTS else (0, POINTS[part])
        assert _totals(_simulate(lab, data, output, answer_states=(f'solve_{part}',))) == want
