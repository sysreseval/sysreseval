"""The Podman 1 lab (lab/sre/_DRAFT_misc/podman1.py) without Docker.

The part-independence tests feed **synthetic** command outputs: for a set of solved parts,
:func:`_synthetic` returns, for every command the grader registers, what root's store of host1, its files
and units, the pulls into empty stores, the registry and client would give, in the formats of the real
outputs (tests/mock_data/podman_helpers/). With those it checks offline that each part alone gives its
points and everything but it gives the total minus its points, that an untouched project scores 0 and that
a solved one reaches the maximum. ``TestReplay`` replays real evaluations recorded in
tests/mock_data/podman1/ by live_review.py.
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

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'podman1.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'podman1'

POINTS = {'part1': 14, 'part2': 16, 'part3': 14, 'part4': 16, 'part5': 16, 'part6': 14, 'bonus': 6}
BONUS_PARTS = ('bonus',)
NON_BONUS_TOTAL = sum(v for k, v in POINTS.items() if k not in BONUS_PARTS)   # 90
BONUS_TOTAL = sum(v for k, v in POINTS.items() if k in BONUS_PARTS)           # 6
STATES = {p: f'solve_{p}' for p in POINTS}
GUESTS = {'host1', 'registry'}
RESTARTS = {'restart_host1': 'host1'}

# some aliases of Debian's /etc/containers/registries.conf.d/shortnames.conf (podman 5.4.2, measured): a drawn
# short name must not be one of them
DEBIAN_ALIASES = {'alpine', 'busybox', 'python', 'registry', 'hello', 'hello-world', 'docker', 'swarm', 'podman',
                  'buildah', 'skopeo', 'centos', 'fedora', 'debian', 'ubuntu', 'almalinux', 'archlinux', 'toolbx'}
# the subordinate ranges the users of init13 already have
INIT13_RANGES = [(100000, 65536), (165536, 65536), (231072, 65536)]


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('podman1_lab_under_test', _LAB_PATH)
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


def _hex(seed: str) -> str:
    import hashlib
    return hashlib.sha256(seed.encode()).hexdigest()


def _container(name, image, image_name, *, ports=None, restart='', mounts=(), create=(), readonly=False,
               id_map=None, labels=None):
    return {"Id": _hex('c' + name), "Name": name, "Image": image, "ImageName": image_name, "ImageDigest": "",
            "Pod": "", "IsInfra": False, "Pid": 100 + len(name), "Status": "running", "Running": True,
            "StartedAt": "", "Health": "",
            "Config": {"User": "", "Env": [], "Labels": labels, "CreateCommand": list(create), "Healthcheck": None,
                       "HealthcheckOnFailureAction": "none"},
            "HostConfig": {"PortBindings": ports or {}, "RestartPolicy": {"Name": restart}, "ReadonlyRootfs": readonly,
                           "IDMappings": {"UidMap": id_map or []}, "PidsLimit": 0, "Memory": 0},
            "Mounts": list(mounts), "Networks": {}, "Ports": ports or {}}


def _snapshot(containers=(), images=(), registries=None, procs=()):
    lines = ["=== containers"] + [json.dumps(c) for c in containers]
    lines += ["=== pods", "=== networks", "=== volumes", "=== images"] + [json.dumps(i) for i in images]
    lines += ["=== secrets", "=== registries", json.dumps(registries or {}), "=== procs"] + list(procs) + ["=== end"]
    return "\n".join(lines) + "\n"


def _pull(ref, ok, image_id='', refused=False):
    if ok:
        return f"=== pull {ref}\nrc=0\n{image_id}\nid={image_id}\n"
    message = ("Error: Source image rejected: A signature was required, but no signature exists" if refused
               else "Error: initializing source: manifest unknown")
    return f"=== pull {ref}\nrc=125\n{message}\nid=\n"


def _synthetic(lab, data, solved):
    """An outputs(machine, command, step) for the set *solved* of solved parts (part1..part6, bonus)."""
    d = data
    reg = d.registry
    cfg = {ref: _hex('cfg' + ref) for ref in
           (f"{d.tool}:{d.tool_tag}", f"{d.mirror_ns}/library/{d.mirror_image}:latest",
            *(f"{d.catalog}:{t}" for t in d.catalog_tags), f"{d.app}:{d.app_tag}", f"{d.signed}:{d.signed_tag}",
            f"{d.rogue}:1")}
    tool_cfg = cfg[f"{d.tool}:{d.tool_tag}"]
    mirror_cfg = cfg[f"{d.mirror_ns}/library/{d.mirror_image}:latest"]

    def registry_out():
        images = {f"{d.tool}:{d.tool_tag}": {"User": None, "Labels": {}},
                  f"{d.mirror_ns}/library/{d.mirror_image}:latest": {"User": None, "Labels": None}}
        for t in d.catalog_tags:
            images[f"{d.catalog}:{t}"] = {"Labels": {lab.REVISION_LABEL: d.revisions[t]}}
        tags = {d.catalog: list(d.catalog_tags), d.signed: []}
        if 'part3' in solved:
            images[f"{d.catalog}:stable"] = images[f"{d.catalog}:{d.catalog_tag}"]
            tags[d.catalog].append('stable')
        if 'part4' in solved:
            images[f"{d.app}:{d.app_tag}"] = {
                "User": "app", "Labels": {lab.VERSION_LABEL: d.app_tag}, "ExposedPorts": {"8080/tcp": {}},
                "Env": ["PATH=/usr/bin", f"APP_VERSION={d.app_tag}"],
                "Healthcheck": {"Test": ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1:8080/health || exit 1"]}}
        if 'part5' in solved:
            images[f"{d.signed}:{d.signed_tag}"] = {"User": None}
        lines = ["=== registry"]
        for repo, repo_tags in tags.items():
            all_tags = list(repo_tags)
            if repo == d.signed and 'part5' in solved:
                all_tags = [d.signed_tag, "sha256-" + _hex('m' + d.signed) + ".sig"]
            lines.append(json.dumps({"tags": all_tags, "repo": repo}))
        for ref, config in images.items():
            key = ref if not ref.endswith(':stable') else f"{d.catalog}:{d.catalog_tag}"
            digest = "sha256:" + (_hex('m' + d.signed) if ref.startswith(d.signed) else _hex('m' + key))
            lines.append(json.dumps({"ref": ref, "digest": digest, "config_digest": "sha256:" + cfg.get(key, _hex(key)),
                                     "config": config}))
        return "\n".join(lines) + "\n=== end\n"

    def host_snapshot():
        containers, procs = [], []
        if 'part1' in solved:
            containers.append(_container(
                "web", _hex('nginx'), "docker.io/library/nginx:alpine", restart="always",
                ports={"80/tcp": [{"HostIp": "", "HostPort": str(d.web_port)}]},
                mounts=[{"Type": "bind", "Source": lab.SITE_DIR, "Destination": lab.NGINX_ROOT, "RW": False}]))
        if 'part2' in solved:
            containers.append(_container("tool", tool_cfg, d.ref(d.tool, d.tool_tag),
                                         create=["podman", "run", "--name", "tool", f"{d.alias}:{d.tool_tag}"]))
        if 'part6' in solved:
            sandbox = _container("sandbox", _hex('alpine'), "docker.io/library/alpine:latest", readonly=True,
                                 id_map=[f"0:{d.userns_start}:{d.userns_size}"])
            containers.append(sandbox)
            procs.append("\t".join([sandbox["Id"], "222", f"0 {d.userns_start} {d.userns_size}",
                                    str(d.userns_start), "0000000000000000", "net:[1]",
                                    str(d.memory_mb * 1024 * 1024), str(d.pids_limit), "max 100000"]))
        registries = {reg: {"Prefix": reg, "Location": reg, "Insecure": True}} if 'part2' in solved else {}
        return _snapshot(containers, registries=registries, procs=procs)

    def registry_snapshot():
        images = [{"Id": _hex('registry'), "RepoTags": ["docker.io/library/registry:latest"]}]
        if 'bonus' in solved:
            images.append({"Id": _hex('alpine'), "RepoTags": [d.bonus_image]})
        return _snapshot(images=images)

    def files_out():
        out = ["=== file /etc/containers/registries.conf.d/shortnames.conf", "[aliases]", '"alpine" = "docker.io/library/alpine"', ""]
        subuid = "etudiant:100000:65536\nstudent:165536:65536\nadmin:231072:65536\n"
        if 'part6' in solved:
            subuid += f"containers:{d.userns_start}:{d.userns_count}\n"
        out += [f"=== file {lab.SUBUID}", subuid, f"=== file {lab.SUBGID}", subuid]
        if 'bonus' in solved:
            out += [f"=== file {lab.CONNECTIONS}",
                    '{"Connection":{"Default":"registry","Connections":{"registry":{"URI":'
                    '"ssh://root@registry:22/run/podman/podman.sock"}}}}', ""]
        else:
            out.append(f"=== missing {lab.CONNECTIONS}")
        return "\n".join(out) + "\n"

    def outputs(machine, command, step):
        if machine == "host1":
            if command.startswith("d=$(mktemp -d /var/tmp/sre-pull."):
                ref = re.search(r"echo '=== pull ([^']+)'", command).group(1)
                if ref == f"{d.alias}:{d.tool_tag}":
                    return _pull(ref, 'part2' in solved, tool_cfg), 0
                if ref.startswith("docker.io/"):
                    return _pull(ref, 'part2' in solved, mirror_cfg), 0
                if ref == d.ref(d.rogue, "1"):
                    refused = 'part5' in solved
                    return _pull(ref, not refused, cfg[f"{d.rogue}:1"], refused=refused), 0
                if ref == d.ref(d.signed, d.signed_tag):
                    return _pull(ref, 'part5' in solved, cfg[f"{d.signed}:{d.signed_tag}"]), 0
                if ref == d.ref(d.tool, d.tool_tag):
                    return _pull(ref, True, tool_cfg), 0
                return _pull(ref, False), 0
            if "=== containers" in command:
                return host_snapshot(), 0
            if "=== unit " in command:
                state = "enabled" if 'part1' in solved else "disabled"
                return f"=== unit podman-restart.service\nUnitFileState={state}\nActiveState=inactive\n", 0
            if "=== file " in command:
                return files_out(), 0
        if machine == "registry":
            if "=== registry" in command:
                return registry_out(), 0
            if "=== containers" in command:
                return registry_snapshot(), 0
        if machine == "client" and "curl" in command:
            if 'part1' in solved:
                return f"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n{d.token}\n\n===SRE_META 1.1 0.002\n===SRE_CODE 200", 0
            return "curl: (7) Failed to connect\n\n===SRE_META 0 0.001\n===SRE_CODE 000", 7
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
        for name in ('registry_port', 'catalog_tags', 'revisions', 'catalog_tag', 'userns_start', 'ssh_public',
                     'alias', 'token'):
            assert getattr(again, name) == getattr(data, name)
        assert str(again.nets.lan) == str(data.nets.lan) and str(again.ips.host1) == str(data.ips.host1)

    def test_draws(self, lab):
        for _ in range(300):
            d = lab.Data.generate()
            assert 5100 <= d.registry_port <= 5999 and 8100 <= d.web_port <= 8999
            assert d.alias not in DEBIAN_ALIASES
            assert len({d.team, d.secure_ns, d.mirror_ns}) == 3
            assert 3 <= len(d.catalog_tags) <= 6 and len(set(d.catalog_tags)) == len(d.catalog_tags)
            assert d.catalog_tag in d.catalog_tags and len(set(d.revisions.values())) == len(d.catalog_tags)
            assert 'stable' not in d.catalog_tags
            # the range of containers is above every user's range, holds the namespace asked
            assert all(d.userns_start >= start + count for start, count in INIT13_RANGES)
            assert d.userns_size <= d.userns_count and d.userns_start % 65536 == 0
            assert 30 <= d.pids_limit <= 90 and 64 <= d.memory_mb <= 192
            assert d.ssh_private.startswith('-----BEGIN OPENSSH PRIVATE KEY-----')
            assert d.ssh_public.startswith('ssh-ed25519 ')
            assert d.nets.lan.subnet_of(lab.IPv4Network('192.168.0.0/16'))

    def test_two_instances_differ(self, lab):
        a, b = lab.Data.generate(), lab.Data.generate()
        assert (a.token, a.ssh_public, a.revisions) != (b.token, b.ssh_public, b.revisions)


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
        # the registry of the examples and its port, never drawn
        assert 'registry.example.com:5000' in course
        for port in re.findall(r':(\d{4})\b', course):
            assert not 5100 <= int(port) <= 5999


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestInitial:
    def test_registry(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'registry')
        unit = files['/etc/containers/systemd/registry.container']
        assert f"PublishPort={data.registry_port}:5000" in unit
        seed = files['/root/seed.sh']
        local = f"localhost:{data.registry_port}"
        assert f"{local}/{data.tool}:{data.tool_tag}" in seed
        assert f"{local}/{data.mirror_ns}/library/alpine:latest" in seed
        assert f"{local}/{data.rogue}:1" in seed
        for tag, revision in data.revisions.items():
            assert f"{local}/{data.catalog}:{tag}" in seed and revision in seed
        assert data.ssh_public in files['/root/.ssh/authorized_keys']

    def test_host1(self, lab, ns, data):
        ops = _state_ops(ns, 'initial')
        files = _files(ops, 'host1')
        assert files[lab.SSH_KEY] == data.ssh_private
        assert 'def main' in files[f"{lab.APP_DIR}/app.py"]
        assert "echo nameserver 127.0.0.1 > /etc/resolv.conf" in _cmds(ops, 'host1')
        assert any(lab.LOAD_CMD in c for c in _cmds(ops, 'host1'))
        # nothing of a part is given: no drop-in, no policy, no key, no subordinate ids of containers
        for path in (lab.REGISTRIES_DROPIN, lab.POLICY, f"{lab.APP_DIR}/Containerfile"):
            assert path not in files
        assert not any('containers:' in c for c in _cmds(ops, 'host1'))


SOLVE_MACHINES = {f'solve_{p}': {'host1'} for p in POINTS}
SOLVE_MACHINES['final'] = {'host1'}


class TestStates:
    @pytest.mark.parametrize('state', sorted(SOLVE_MACHINES))
    def test_machines(self, ns, state):
        assert {m for (_s, m) in _state_ops(ns, state)} == SOLVE_MACHINES[state]

    def test_solutions(self, lab, ns, data):
        assert any(f"-p {data.web_port}:80" in c and '--restart=always' in c
                   for c in _cmds(_state_ops(ns, 'solve_part1')))
        files2 = _files(_state_ops(ns, 'solve_part2'))
        assert f'"{data.alias}" = "{data.registry}/{data.tool}"' in files2[lab.REGISTRIES_DROPIN]
        assert any(f"docker://{data.registry}/{data.catalog}:stable" in c for c in _cmds(_state_ops(ns, 'solve_part3')))
        assert '--format docker' in ' '.join(_cmds(_state_ops(ns, 'solve_part4')))
        files5 = _files(_state_ops(ns, 'solve_part5'))
        policy = json.loads(files5[lab.POLICY])
        assert policy['default'] == [{'type': 'insecureAcceptAnything'}]
        assert f"{data.registry}/{data.secure_ns}" in policy['transports']['docker']
        assert 'use-sigstore-attachments: true' in files5[f"{lab.REGISTRIES_D}/lab.yaml"]
        assert any(f"--userns=auto:size={data.userns_size}" in c for c in _cmds(_state_ops(ns, 'solve_part6')))
        assert any('podman image scp' in c for c in _cmds(_state_ops(ns, 'solve_bonus')))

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
        assert routes == []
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
        fields['tag_count'] = str(len(data.catalog_tags) + 1)      # stable counted
        fields['revision'] = fields['revision'] + 'x'
        wrong = {key: json.dumps(fields) if isinstance(value, str) else fields}
        grades = _grades(_simulate(lab, data, _synthetic(lab, data, {'part3'}), answers=wrong))
        assert grades['answer_tag_count'][0] == grades['answer_revision'][0] == 0
        assert grades['stable_same_digest'][0] == 6

    @pytest.mark.parametrize('entries, points', [
        # what `podman info` printed for drop-ins with which a pull from the registry works...
        ({"{host}:{port}": ("{host}:{port}", True)}, 2),
        ({"{host}": ("{host}", True)}, 2),
        # ... and with which it fails, or works for one repository only
        ({}, 0),
        ({"{host}:{port}": ("{host}:{port}", False)}, 0),
        ({"{host}": ("{host}", True), "{host}:{port}": ("{host}:{port}", False)}, 0),
        ({"{short}": ("{short}", True)}, 0),
        ({"docker.io": ("docker.io", True)}, 0),
        ({"{host}": ("{host}:{port}", True)}, 0),
        ({"{host}:{port}": ("localhost:5000", True)}, 0),
        ({"*.{host}": ("", True)}, 0),
        ({"{host}:{port}/{tool}": ("{host}:{port}/{tool}", True)}, 0),
    ])
    def test_the_drop_in_must_cover_the_registry(self, lab, data, entries, points, tmp_pub_dir):
        host, _, port = data.registry.partition(':')
        names = dict(host=host, port=port, short=host[:-1], tool=data.tool)
        registries = {prefix.format(**names): {
            "Prefix": prefix.format(**names), "Location": location.format(**names), "Insecure": insecure,
            "PullFromMirror": "", "Mirrors": None, "Blocked": False, "MirrorByDigestOnly": False}
            for prefix, (location, insecure) in entries.items()}
        outputs = _synthetic(lab, data, {'part2'})

        def with_registries(machine, command, step):
            out, code = outputs(machine, command, step)
            if machine == 'host1' and '=== registries' in out:
                out = re.sub(r'(=== registries\n).*\n', lambda m: m[1] + json.dumps(registries) + '\n', out)
            return out, code

        assert _grades(_simulate(lab, data, with_registries))['registry_insecure'] == (points, 2)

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

    def test_signature_policy_not_bypassed(self, lab, data, tmp_pub_dir):
        """A policy that accepts everything (the default) gives part 5 nothing, even with a signed image."""
        outputs = _synthetic(lab, data, {'part5'})

        def unrefused(machine, command, step):
            if machine == 'host1' and f"=== pull {data.ref(data.rogue, '1')}" in command:
                return f"=== pull x\nrc=0\nabc\nid=abc\n", 0
            return outputs(machine, command, step)

        grades = _grades(_simulate(lab, data, unrefused))
        assert grades['unsigned_refused'][0] == grades['signed_accepted'][0] == grades['others_accepted'][0] == 0
        assert grades['signature_stored'][0] == 4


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


@pytest.mark.skipif(not (MOCK / 'untouched.json').exists(), reason='no live captures in tests/mock_data/podman1/ yet')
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
