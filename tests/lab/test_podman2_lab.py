"""The Podman 2 lab (lab/sre/_DRAFT_misc/podman2.py) without Docker.

The part-independence tests feed **synthetic** command outputs: for a set of solved parts,
:func:`_synthetic` returns, for every command the grader registers, what root's store of host1, its files
and units, the probe of host1 and client would give, in the formats of the real
outputs (tests/mock_data/podman_helpers/). With those it checks offline that each part alone gives its
points and everything but it gives the total minus its points, that an untouched project scores 0 and that
a solved one reaches the maximum. ``TestReplay`` replays real evaluations recorded in
tests/mock_data/podman2/ by live_review.py.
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

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'podman2.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'podman2'

POINTS = {'part1': 16, 'part2': 8, 'part3': 16, 'part4': 14, 'part5': 16, 'part6': 12, 'bonus': 6}
BONUS_PARTS = ('bonus',)
NON_BONUS_TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)   # 82
BONUS_TOTAL = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6
STATES = {p: f'solve_{p}' for p in POINTS}
GUESTS = {'host1'}
RESTARTS = {'restart_host1': 'host1'}

# the users of init13 (no drawn name may be one of them)
INIT13_USERS = {'root', 'etudiant', 'student', 'admin', 'nobody', 'tcpdump'}
# the subordinate ranges the users of init13 already have
INIT13_RANGES = [(100000, 65536), (165536, 65536), (231072, 65536)]


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('podman2_lab_under_test', _LAB_PATH)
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

DEV_UID, USER_UID = 1003, 1004


def _hex(seed: str) -> str:
    import hashlib
    return hashlib.sha256(seed.encode()).hexdigest()


def _container(name, *, ports=None, restart='', mounts=(), id_map=(), networks=(), pod='', infra=False):
    return {"Id": _hex('c' + name), "Name": name, "Image": _hex('i' + name), "ImageName": "", "Pod": pod,
            "IsInfra": infra, "Pid": 100 + len(name), "Status": "running", "Running": True, "Health": "",
            "Config": {"Env": [], "Labels": None, "CreateCommand": []},
            "HostConfig": {"PortBindings": ports or {}, "RestartPolicy": {"Name": restart}, "UsernsMode": "private",
                           "IDMappings": {"UidMap": list(id_map)}},
            "Mounts": list(mounts), "Networks": {n: {"IPAddress": "10.1.1.2"} for n in networks},
            "Ports": ports or {}}


def _proc(c, uid_map, net_ns, memory='max', pids='2048', cpu='max 100000'):
    return "\t".join([c["Id"], "300", uid_map, "1003", "0000000000000000", net_ns, memory, pids, cpu])


def _snapshot(containers=(), pods=(), networks=(), procs=()):
    lines = ["=== containers"] + [json.dumps(c) for c in containers]
    lines += ["=== pods"] + [json.dumps(p) for p in pods]
    lines += ["=== networks"] + [json.dumps(n) for n in networks]
    lines += ["=== volumes", "=== images", "=== secrets", "=== registries", "{}", "=== procs"] + list(procs)
    return "\n".join(lines + ["=== end"]) + "\n"


def _page(body):
    return f"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n{body}\n\n===SRE_META 1.1 0.002\n===SRE_CODE 200"


_REFUSED = "curl: (7) Failed to connect\n\n===SRE_META 0 0.001\n===SRE_CODE 000"


def _synthetic(lab, data, solved):
    """An outputs(machine, command, step) for the set *solved* of solved parts (part1..part6, bonus)."""
    d = data
    dev_map = f"0 {DEV_UID} 1;1 {d.dev_start} 65536"
    user_map = f"0 {USER_UID} 1;1 {d.user_start} 65536"
    store = json.dumps({"service": "sre-app", "store": "redis", "visits": 1})

    def dev_snapshot():
        containers, pods, networks, procs = [], [], [], []
        if 'part2' in solved:
            c = _container("front", ports={"80/tcp": [{"HostPort": str(d.low_port)}]})
            containers.append(c)
            procs.append(_proc(c, dev_map, "net:[2]"))
        if 'part3' in solved:
            # rootless --userns=keep-id, as Podman 5.4 reports it
            containers.append(_container("notes", id_map=["0:1:1003", "1003:0:1", "1004:1004:64533"],
                                         mounts=[{"Type": "bind", "Destination": "/notes", "RW": True}]))
        if 'part4' in solved:
            db = _container("db", networks=[d.net_name])
            db["Ports"] = {"6379/tcp": None}
            app = _container("app", networks=[d.net_name],
                             ports={"8080/tcp": [{"HostPort": str(d.app_port)}]})
            containers += [db, app]
            networks.append({"name": d.net_name, "subnets": [{"subnet": str(d.nets.apps), "gateway": "x"}]})
        if 'part5' in solved:
            pod_id = _hex('pod')
            infra = _container("abc-infra", pod=pod_id, infra=True)
            cache = _container(f"{d.pod_name}-cache", pod=pod_id)
            web = _container(f"{d.pod_name}-web", pod=pod_id)
            containers += [infra, cache, web]
            pods.append({"Name": d.pod_name, "Id": pod_id, "State": "Running",
                         "Containers": [{"Id": c["Id"]} for c in (infra, cache, web)],
                         "PortBindings": {"8080/tcp": [{"HostPort": str(d.pod_port)}]}})
            procs += [_proc(c, dev_map, "net:[5]") for c in (infra, cache, web)]
        if 'part6' in solved:
            c = _container("cruncher")
            containers.append(c)
            procs.append(_proc(c, dev_map, "net:[6]", memory=str(d.memory_mb * 1024 * 1024),
                               pids=str(d.pids_limit), cpu=d.cpu_max))
        if 'bonus' in solved:
            containers.append(_container(d.keeper, restart="always"))
        return _snapshot(containers, pods, networks, procs)

    def user_snapshot():
        if 'part1' not in solved:
            return ph.NO_SESSION + "\n"
        site = _container("site", ports={"80/tcp": [{"HostPort": str(d.site_port)}]})
        return _snapshot([site], procs=[_proc(site, user_map, "net:[1]")])

    def files_out():
        subuid = f"etudiant:100000:65536\n{d.dev}:{d.dev_start}:65536\n"
        if 'part1' in solved:
            subuid += f"{d.user}:{d.user_start}:65536\n"
        out = [f"=== file {lab.SUBUID}", subuid, f"=== file {lab.SUBGID}", subuid]
        if 'part2' in solved:
            out += [f"=== file {lab.SYSCTL_FILE}", f"{lab.PORT_KEY} = {d.low_port}", ""]
        else:
            out.append(f"=== missing {lab.SYSCTL_D}/*.conf")
        out += [f"=== file {lab.LINGER_DIR}/{d.dev}", ""]
        if 'part1' in solved:
            out += [f"=== file {lab.LINGER_DIR}/{d.user}", ""]
        return "\n".join(out) + "\n"

    def probe_out():
        blocks = {
            "port_start": str(d.low_port) if 'part2' in solved else "1024",
            "dev_uid": str(DEV_UID),
            "user_uid": str(USER_UID) if 'part1' in solved else f"id: '{d.user}': no such user",
            "uploads": str(d.host_uid(d.uploads_uid)) if 'part3' in solved else "stat: cannot statx: No such file",
            "notes": str(DEV_UID) if 'part3' in solved else "stat: cannot statx: No such file",
        }
        return "".join(f"=== probe {k}\n{v}\n" for k, v in blocks.items())

    def outputs(machine, command, step):
        if machine == "host1":
            if "=== containers" in command:
                return (dev_snapshot() if f"runuser -u {d.dev} " in command else user_snapshot()), 0
            if "=== probe " in command:
                return probe_out(), 0
            if "=== unit " in command:
                state = "enabled" if 'bonus' in solved else "disabled"
                return f"=== unit podman-restart.service\nUnitFileState={state}\n", 0
            if "=== file " in command:
                return files_out(), 0
        if machine == "client" and "curl" in command:
            port = int(re.search(r"http://host1:(\d+)/", command).group(1))
            if port == d.site_port and 'part1' in solved:
                return _page(d.token), 0
            if port == d.low_port and 'part2' in solved:
                return _page("<title>Welcome to nginx!</title>"), 0
            if port == d.app_port and 'part4' in solved:
                return _page(store), 0
            if port == d.pod_port and 'part5' in solved:
                return _page(store), 0
            return _REFUSED, 7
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
        for name in ('dev', 'dev_start', 'user', 'user_start', 'token', 'uid_in', 'uid_back', 'cpus'):
            assert getattr(again, name) == getattr(data, name)
        assert str(again.nets.apps) == str(data.nets.apps) and str(again.ips.host1) == str(data.ips.host1)

    def test_draws(self, lab):
        for _ in range(300):
            d = lab.Data.generate()
            assert d.dev != d.user and not {d.dev, d.user} & INIT13_USERS
            assert d.dev_start != d.user_start and d.dev_start % 65536 == 0 == d.user_start % 65536
            for start in (d.dev_start, d.user_start):
                assert all(start >= s + c for s, c in INIT13_RANGES)
            assert len({d.site_port, d.app_port, d.pod_port}) == 3 and d.low_port < 1024
            assert len({d.uid_in, d.uid_back, d.uploads_uid}) == 3
            assert all(100 <= u < 1000 and u != 101 for u in (d.uid_in, d.uid_back, d.uploads_uid))
            assert d.nets.apps.subnet_of(lab.IPv4Network('10.0.0.0/8'))
            assert not d.nets.apps.overlaps(lab.IPv4Network('10.88.0.0/15'))
            assert d.net_name != d.pod_name and d.keeper not in (d.net_name, d.pod_name)
            assert d.cpu_max.endswith(' 100000')

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        assert (a.token, a.notes_file, a.dev_start, a.uid_in) != (b.token, b.notes_file, b.dev_start, b.uid_in)

    def test_mapping(self, lab):
        d = lab.Data.generate()
        assert d.host_uid(1) == d.dev_start and d.host_uid(101) == d.dev_start + 100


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
        assert 'carol:300000:65536' in course
        # the example range is not a multiple of 65536: never a drawn start
        assert 300000 % 65536
        for name in lab.USERS:
            assert f" {name} " not in course and f"`{name}`" not in course


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestInitial:
    def test_dev(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        cmds = _cmds(ops, 'host1')
        assert any(f"--add-subuids {ph.subid_range(data.dev_start)}" in c for c in cmds)
        assert any(f"loginctl enable-linger {data.dev}" in c for c in cmds)
        assert any(f"runuser -l {data.dev} -c" in c and lab.LOAD_CMD in c for c in cmds)
        assert 'def main' in _files(ops, 'host1')[f"/home/{data.dev}/app/app.py"]
        # the kernel of the guest has its own value, 1024: nothing sets it before part 2
        assert not any(lab.PORT_KEY in c for c in cmds)

    def test_nothing_of_a_part_given(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        cmds = ' '.join(_cmds(ops))
        assert data.user not in cmds and lab.SYSCTL_FILE not in _files(ops)
        assert 'podman run' not in cmds and 'podman network' not in cmds and 'podman pod' not in cmds


SOLVE_MACHINES = {f'solve_{p}': {'host1'} for p in POINTS}
SOLVE_MACHINES['final'] = {'host1'}


class TestStates:
    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_machines(self, ns, state):
        assert {m for (_s, m) in _state_ops(ns, state)} == SOLVE_MACHINES[state]

    def test_solutions(self, lab, ns, data):
        part1 = _cmds(_state_ops(ns, 'solve_part1'))
        assert any(f"--add-subuids {ph.subid_range(data.user_start)}" in c for c in part1)
        assert any(f"runuser -l {data.user} -c" in c and 'podman run' in c for c in part1)
        assert any(f"{lab.PORT_KEY} = {data.low_port}" in c for c in _cmds(_state_ops(ns, 'solve_part2')))
        assert any(f"podman unshare chown {data.uploads_uid}:{data.uploads_uid}" in c
                   for c in _cmds(_state_ops(ns, 'solve_part3')))
        assert any(f"--subnet {data.nets.apps}" in c for c in _cmds(_state_ops(ns, 'solve_part4')))
        assert any(f"--pod {data.pod_name}" in c for c in _cmds(_state_ops(ns, 'solve_part5')))
        assert any(f"--cpus {data.cpus}" in c for c in _cmds(_state_ops(ns, 'solve_part6')))
        assert any('systemctl --user enable podman-restart.service' in c for c in _cmds(_state_ops(ns, 'solve_bonus')))
        # every part but the first runs as dev (the root steps of part 2 apart)
        for p in ('part3', 'part4', 'part5', 'part6', 'bonus'):
            assert all(c.startswith(f"runuser -l {data.dev} -c") for c in _cmds(_state_ops(ns, f'solve_{p}')))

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

    def test_wrong_answers(self, lab, data, tmp_pub_dir):
        final = _simulate(lab, data, _nothing).get_cheat_answers('final')
        (key, value), = final.items()
        fields = json.loads(value) if isinstance(value, str) else dict(value)
        fields['host_uid'] = str(data.dev_start + data.uid_in)          # the off-by-one
        fields['container_uid'] = str(data.uid_back + 1)
        wrong = {key: json.dumps(fields) if isinstance(value, str) else fields}
        grades = _grades(_simulate(lab, data, _synthetic(lab, data, {'part3'}), answers=wrong))
        assert grades['answer_host_uid'][0] == grades['answer_container_uid'][0] == 0
        assert grades['uploads_owner'][0] == 4

    def test_a_second_range_loses_the_range_points(self, lab, data, tmp_pub_dir):
        """The automatic range of useradd left beside the one asked: not exactly the range."""
        outputs = _synthetic(lab, data, {'part1'})

        def two_ranges(machine, command, step):
            out, code = outputs(machine, command, step)
            if machine == 'host1' and "=== file " in command and "=== probe" not in command:
                out = out.replace(f"{data.user}:{data.user_start}:65536\n",
                                  f"{data.user}:296608:65536\n{data.user}:{data.user_start}:65536\n")
            return out, code

        grades = _grades(_simulate(lab, data, two_ranges))
        assert grades['user_subuids'][0] == grades['user_subgids'][0] == 0
        assert grades['site_page'][0] == 4

    def test_runtime_sysctl_only(self, lab, data, tmp_pub_dir):
        outputs = _synthetic(lab, data, {'part2'})

        def no_file(machine, command, step):
            out, code = outputs(machine, command, step)
            if machine == 'host1' and "=== file " in command and "=== probe" not in command:
                out = out.replace(f"=== file {lab.SYSCTL_FILE}", f"=== file /etc/other")
            return out, code

        grades = _grades(_simulate(lab, data, no_file))
        assert grades['port_runtime'][0] == 2 and grades['port_persistent'][0] == 0

    def test_forms_have_their_final_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing)
        final = grade.get_cheat_answers('final')
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert len(forms) == 1 and all(q.question_hash in final for q in forms)

    def test_every_question_has_its_own_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 8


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


@pytest.mark.skipif(not (MOCK / 'untouched.json').exists(), reason='no live captures in tests/mock_data/podman2/ yet')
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
