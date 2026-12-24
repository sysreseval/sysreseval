"""lib/tofu_helpers.py: the commands of the states and of the grader, and the parsers.

The fixtures of tests/mock_data/tofu_helpers/ are outputs of the commands of the module, run by evaluations
of the OpenTofu lab on OpenTofu 1.13.13 with the provider kreuzwerker/docker 4.7.0, inside a lab machine
(devops13 1.45, Kathara, 2026-12-24): an empty directory, a project with variables and further plans, the
workspaces, a project whose state lock is held by an ``apply`` waiting at its prompt and whose files have a
mistake, an encrypted state read with its passphrase, a module called with ``for_each``.

The commands are also run for real, under sh, against a stand-in ``tofu`` that logs how it is called.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import tofu_helpers as th  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / 'tofu_helpers'

needs_jq = pytest.mark.skipif(shutil.which('jq') is None, reason="jq is not installed")
needs_linux_proc = pytest.mark.skipif(not Path('/proc/self/stat').exists() or shutil.which('setsid') is None,
                                      reason="needs /proc and setsid (Linux)")


def _read(name):
    return (MOCK / f'{name}.txt').read_text()


def _sh(command, **kwargs):
    return subprocess.run(['sh', '-c', command], capture_output=True, text=True, timeout=60, **kwargs)


# ---------------------------------------------------------------------------
# state side
# ---------------------------------------------------------------------------


class TestStateSide:
    def test_cli_config_names_the_mirror_and_closes_the_registry(self):
        text = th.cli_config()
        assert f'path    = "{th.MIRROR_DIR}"' in text
        assert text.index('filesystem_mirror') < text.index('direct')
        assert text.count('"registry.opentofu.org/*/*"') == 2 and 'exclude' in text
        assert text.count('{') == text.count('}') == 3
        assert '"/srv/mirror"' in th.cli_config("/srv/mirror")

    def test_required_providers(self):
        assert 'source = "kreuzwerker/docker"' in th.REQUIRED_PROVIDERS
        assert th.REQUIRED_PROVIDERS.startswith('terraform {\n') and th.REQUIRED_PROVIDERS.endswith('}\n')
        assert th.REQUIRED_PROVIDERS.count('{') == th.REQUIRED_PROVIDERS.count('}') == 3
        assert th.PROVIDER_ADDRESS == "registry.opentofu.org/kreuzwerker/docker"

    def test_tofu_cmd(self):
        assert th.tofu_cmd("/root/tofu/first", "plan") == "cd /root/tofu/first && env TF_IN_AUTOMATION=1 tofu plan"
        assert th.tofu_cmd("/a b", "plan").startswith("cd '/a b' && ")
        command = th.tofu_cmd("/p", "plan", env={"TF_VAR_password": "it's a $ecret"}, workspace="dev")
        assert "TF_WORKSPACE=dev" in command
        out = _sh(command.replace(" tofu plan", " sh -c 'printf %s \"$TF_VAR_password/$TF_WORKSPACE\"'")
                  .replace("cd /p && ", ""))
        assert out.stdout == "it's a $ecret/dev"

    def test_a_name_that_is_no_variable_is_refused(self):
        for name in ("A B", "X;rm", "", "1X", "a-b"):
            with pytest.raises(ValueError):
                th.tofu_cmd("/p", "plan", env={name: "v"})

    def test_variables_env(self):
        assert th.variables_env({"port": 8080, "color": "teal"}) == {"TF_VAR_port": "8080", "TF_VAR_color": "teal"}
        assert th.variables_env(None) == {} and th.variables_env({}) == {}

    def test_init_and_apply(self):
        assert th.init_cmd("/p") == "cd /p && env TF_IN_AUTOMATION=1 tofu init -input=false -no-color 2>&1 | tail -3"
        apply = th.apply_cmd("/p")
        assert "tofu apply -input=false -no-color -auto-approve 2>&1 | tail -4; true" in apply
        apply = th.apply_cmd("/p", env={"TF_VAR_x": "1"}, workspace="dev", options="-refresh=false")
        assert "TF_WORKSPACE=dev TF_VAR_x=1 tofu apply -input=false -no-color -auto-approve -refresh=false 2>&1" in apply
        assert _sh("true; " + apply.replace("cd /p && ", "").replace(" tofu ", " false ")).returncode == 0

    def test_write_project(self):
        written = []

        class Scheme:
            def file(self, machine, path, content, permissions=0o644, step=1):
                written.append((machine, path, content, permissions, step))

        th.write_project(Scheme(), "infra", "/root/tofu/x/", {"main.tf": "a\n", "modules/unit/main.tf": "b\n"}, step=3)
        assert written == [("infra", "/root/tofu/x/main.tf", "a\n", 0o644, 3),
                           ("infra", "/root/tofu/x/modules/unit/main.tf", "b\n", 0o644, 3)]


# ---------------------------------------------------------------------------
# the commands, read by a shell
# ---------------------------------------------------------------------------


COMMANDS = {
    'init': th.init_cmd("/root/tofu/a b"),
    'apply': th.apply_cmd("/root/tofu/x", env={"TF_VAR_k": "v'w"}, workspace="dev"),
    'holder_start': th.holder_start_cmd("/root/tofu/repair", "/var/lib/sre-lab/holder", "/var/lib/sre-lab/holder.log"),
    'holder': th.holder_cmd("/var/lib/sre-lab/holder"),
    'probe': th.probe_cmd("/root/tofu/first"),
    'probe_full': th.probe_cmd("/root/tofu/it's", env={"TF_VAR_a": "x y"}, workspace="dev",
                               plans={"other": {"color": "teal"}, "bad": {"port": "1", "color": "it's"}}),
    'raw_state': th.raw_state_cmd("/root/tofu/secrets"),
    'secret_scan': th.secret_scan_cmd("/root/tofu/secrets", {"password": "p'a$s", "license": "K-1"}),
}


class TestCommandsSyntax:
    @pytest.mark.parametrize('name', sorted(COMMANDS))
    def test_sh_reads_it(self, name):
        result = subprocess.run(['sh', '-n', '-c', COMMANDS[name]], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr

    def test_refused_keys(self):
        with pytest.raises(ValueError):
            th.probe_cmd("/p", plans={"a b": {}})
        with pytest.raises(ValueError):
            th.probe_cmd("/p", workspace="a b")
        with pytest.raises(ValueError):
            th.secret_scan_cmd("/p", {"a b": "x"})
        with pytest.raises(ValueError):
            th.secret_scan_cmd("/p", {"password": ""})

    def test_every_grader_command_of_tofu_names_no_lock_or_only_reads(self):
        command = COMMANDS['probe_full']
        for piece in command.split("tofu ")[1:]:
            verb = piece.split()[0]
            assert verb in ("workspace", "show", "output", "validate", "plan"), verb
            if verb == "plan":
                assert "-lock=false" in piece.split(';')[0] and "-input=false" in piece.split(';')[0]
        assert " apply" not in command and " init" not in command and "workspace new" not in command


# ---------------------------------------------------------------------------
# the probe, run under sh against a stand-in tofu
# ---------------------------------------------------------------------------

FAKE_TOFU = r'''#!/bin/sh
# a stand-in: logs its call (workspace, variables, arguments), answers by verb
echo "ws=${TF_WORKSPACE:-} auto=${TF_IN_AUTOMATION:-} a=${TF_VAR_a:-} | $*" >> "$FAKE_LOG"
case "$1" in
    workspace) printf '  default\n* dev\n  prod\n';;
    show) echo '{"values": {"root_module": {"resources": [{"address": "docker_container.web", "mode": "managed", "type": "docker_container", "name": "web", "values": {"name": "w1", "image": "sha256:x", "extra": 1, "env": ["A=1"]}, "sensitive_values": {"env": [true]}}], "child_modules": [{"resources": [{"address": "module.m[\"k\"].docker_container.this", "mode": "managed", "type": "docker_container", "name": "this", "index": null, "values": {"name": "w2"}}]}]}}}';;
    output) echo '{"url": {"value": "http://infra:8080/", "sensitive": false}, "n": {"value": 3}}';;
    validate) echo '{"valid": false, "error_count": 1, "diagnostics": [{"severity": "warning", "summary": "W"}, {"severity": "error", "summary": "Reference to undeclared resource"}]}';;
    plan)
        case "$*" in
            *"color=bad"*) echo "Error: Invalid value for variable" >&2; echo "noise"; exit 1;;
            *"-var"*) echo "  # docker_container.web must be replaced"; echo "      ~ name = x"; echo "Plan: 1 to add, 0 to change, 1 to destroy."; exit 2;;
            *) echo "No changes. Your infrastructure matches the configuration."; exit 0;;
        esac;;
esac
'''


@pytest.fixture()
def fake(tmp_path, monkeypatch):
    """A directory tree with a stand-in tofu first on PATH; ``fake.log()`` gives the calls."""
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    tofu = bindir / 'tofu'
    tofu.write_text(FAKE_TOFU)
    tofu.chmod(0o755)
    log = tmp_path / 'calls.log'
    monkeypatch.setenv('PATH', f"{bindir}:{os.environ['PATH']}")
    monkeypatch.setenv('FAKE_LOG', str(log))

    class Fake:
        root = tmp_path

        @staticmethod
        def project(name, tf=True, workspaces=()):
            d = tmp_path / name
            (d / '.terraform' / 'modules').mkdir(parents=True)
            if tf:
                (d / 'main.tf').write_text('# a project\n')
            (d / th.LOCK_FILE).write_text(f'provider "{th.PROVIDER_ADDRESS}" {{\n  version = "4.7.0"\n}}\n')
            (d / '.terraform' / 'modules' / 'modules.json').write_text(
                '{"Modules":[{"Key":"","Source":"","Dir":"."},{"Key":"m","Source":"./modules/m","Dir":"modules/m"}]}')
            for ws in workspaces:
                (d / th.WORKSPACES_DIR / ws).mkdir(parents=True)
            return d

        @staticmethod
        def log():
            return log.read_text().splitlines() if log.exists() else []

    return Fake


@needs_jq
class TestProbeUnderSh:
    def test_a_project(self, fake):
        d = fake.project('p')
        out = _sh(th.probe_cmd(str(d), env={"TF_VAR_a": "x y"},
                               plans={"other": {"color": "teal"}, "bad": {"color": "bad"}}))
        assert out.returncode == 0 and out.stderr == ''
        probe = th.parse_probe(out.stdout)
        assert probe.present and probe.status == "present" and probe.initialised
        assert probe.module_source("m") == "./modules/m" and probe.module_source("other") == ''
        assert probe.workspaces == ["default", "dev", "prod"] and probe.current_workspace == "dev"
        web = probe.named("docker_container", "w1")
        assert web.address == "docker_container.web" and web.module == '' and web.value("image") == "sha256:x"
        assert "extra" not in web.values, "only the kept attributes travel"
        assert th.env_of(web) == {"A": "1"} and th.sensitive_marks(web.sensitive.get("env"))
        inner = probe.at('module.m["k"].docker_container.this')
        assert inner.module == 'module.m["k"]' and probe.managed("docker_container", module='module.m["k"]') == [inner]
        assert probe.outputs == {"url": "http://infra:8080/", "n": 3}
        assert probe.valid is False and probe.errors == ["Reference to undeclared resource"]
        assert probe.plan.clean and probe.plan.text.startswith("No changes")
        other = probe.plans["other"]
        assert other.changes and not other.clean and not other.refused
        assert other.text.splitlines() == ["  # docker_container.web must be replaced",
                                           "Plan: 1 to add, 0 to change, 1 to destroy."]
        bad = probe.plans["bad"]
        assert bad.refused and bad.refused_by_validation() and "noise" not in bad.text
        calls = fake.log()
        assert all(c.startswith("ws= auto=1 a=x y | ") for c in calls), calls
        assert [c.split(" | ")[1].split()[0] for c in calls] == ["workspace", "show", "output", "validate", "plan",
                                                                 "plan", "plan"]
        assert any("-var color=teal" in c for c in calls)

    def test_a_workspace_is_named_to_every_command(self, fake):
        d = fake.project('p', workspaces=("dev",))
        probe = th.parse_probe(_sh(th.probe_cmd(str(d), workspace="dev")).stdout)
        assert probe.present
        assert all(c.startswith("ws=dev ") for c in fake.log()) and len(fake.log()) == 5

    def test_nothing_of_tofu_runs_without_a_project(self, fake):
        empty = fake.project('empty', tf=False)
        for directory, status in ((empty, "empty"), (fake.root / 'nowhere', "missing")):
            out = _sh(th.probe_cmd(str(directory), plans={"x": {"a": "b"}}))
            probe = th.parse_probe(out.stdout)
            assert out.returncode == 0 and probe.status == status and not probe.present
            assert probe.resources == [] and probe.plan.rc is None and not probe.initialised
        assert fake.log() == []

    def test_nothing_of_tofu_runs_for_a_workspace_that_does_not_exist(self, fake):
        d = fake.project('p', workspaces=("dev",))
        probe = th.parse_probe(_sh(th.probe_cmd(str(d), workspace="prod")).stdout)
        assert probe.status == "no workspace" and not probe.present
        assert fake.log() == [] and not (d / th.WORKSPACES_DIR / "prod").exists()

    def test_the_default_workspace_needs_no_directory(self, fake):
        d = fake.project('p')
        assert th.parse_probe(_sh(th.probe_cmd(str(d), workspace="default")).stdout).present

    def test_a_tofu_that_answers_nothing(self, fake, tmp_path):
        (tmp_path / 'bin' / 'tofu').write_text('#!/bin/sh\nexit 1\n')
        probe = th.parse_probe(_sh(th.probe_cmd(str(fake.project('p')))).stdout)
        assert probe.present and probe.resources == [] and probe.outputs == {} and probe.valid is None
        assert probe.plan.refused and not probe.plan.refused_by_validation() and probe.workspaces == []


# ---------------------------------------------------------------------------
# the parsers on short texts
# ---------------------------------------------------------------------------


class TestParsers:
    def test_no_output(self):
        for text in ('', None, 'garbage\n', '=== probe dir\n'):
            probe = th.parse_probe(text)
            assert not probe.present and probe.resources == [] and probe.plans == {} and probe.plan.rc is None

    def test_broken_blocks_do_not_raise(self):
        text = ("=== probe dir\npresent\n=== probe lock\n=== probe modules\n{not json\n=== probe workspaces\n"
                "=== probe show\n{\"a\": 1}\n=== probe output\n[1]\n=== probe validate\n{\"valid\": \"yes\"}\n"
                "=== probe plan\nrc=abc\nPlan: x\n")
        probe = th.parse_probe(text)
        assert probe.present and probe.modules == [] and probe.resources == [] and probe.outputs == {}
        assert probe.valid is None and probe.plan.rc is None and probe.plan.text == "Plan: x"
        assert not probe.plan.clean and not probe.plan.changes and not probe.plan.refused

    def test_resource_module(self):
        r = th.Resource
        assert r(address="docker_container.web", mode="managed", type="docker_container", name="web").module == ''
        assert r(address='module.service["blog"].docker_container.this', mode="managed", type="docker_container",
                 name="this").module == 'module.service["blog"]'
        assert r(address="module.a.module.b.docker_network.n", mode="managed", type="docker_network",
                 name="n").module == "module.a.module.b"
        assert r(address="module.a.data.docker_image.i", mode="data", type="docker_image", name="i").module == "module.a"
        assert r(address="docker_container.web[0]", mode="managed", type="docker_container", name="web").module == ''

    def test_resource_value(self):
        res = th.Resource(values={"memory": 0, "name": None, "restart": "no"})
        assert res.value("memory") == 0 and res.value("name", "x") == "x" and res.value("absent") is None

    def test_data_sources_are_not_managed(self):
        text = ('=== probe dir\npresent\n=== probe show\n'
                + json.dumps([{"address": "data.docker_image.i", "mode": "data", "type": "docker_image", "name": "i",
                               "values": {"name": "nginx"}},
                              {"address": "docker_image.i", "mode": "managed", "type": "docker_image", "name": "i",
                               "values": {"name": "nginx"}}]) + "\n")
        probe = th.parse_probe(text)
        assert len(probe.resources) == 2 and [r.address for r in probe.managed()] == ["docker_image.i"]
        assert probe.named("docker_image", "nginx").mode == "managed" and probe.named("docker_image", "x") is None

    def test_env_of(self):
        assert th.env_of(None) == {}
        assert th.env_of(th.Resource(values={"env": ["A=1", "B=x=y", "C"]})) == {"A": "1", "B": "x=y", "C": ""}
        assert th.env_of(th.Resource(values={"env": None})) == {}

    def test_sensitive_marks(self):
        assert th.sensitive_marks(True) and th.sensitive_marks([False, False, True])
        assert th.sensitive_marks({"input": True}) and th.sensitive_marks({"a": [{"b": True}]})
        for nothing in (False, None, [], {}, [False, {}], {"a": False}, "true", 1):
            assert not th.sensitive_marks(nothing)

    def test_holder(self):
        assert th.parse_holder("alive\n") == "alive" and th.parse_holder(" gone") == "gone"
        assert th.parse_holder("none") == "none"
        assert th.parse_holder('') == '' and th.parse_holder(None) == '' and th.parse_holder("sh: error") == ''

    def test_secret_scan(self):
        assert th.parse_secret_scan("scan done\n") == {}
        assert th.parse_secret_scan("password\tmain.tf\npassword\ta b/c\nlicense\tterraform.tfstate\nscan done\n") == {
            "password": ["main.tf", "a b/c"], "license": ["terraform.tfstate"]}
        for cut in ('', None, "scan missing\n", "password\tmain.tf\n"):
            assert th.parse_secret_scan(cut) is None

    def test_raw_state(self):
        text = ('{"file":"terraform.tfstate","keys":["encrypted_data","encryption_version","lineage","meta","serial"],'
                '"providers":["key_provider.pbkdf2.main"]}\n'
                '{"file": "terraform.tfstate.backup", "missing": true}\nnoise\n{"file": "x", "unreadable": true}\n')
        states = th.parse_raw_state(text)
        state = states["terraform.tfstate"]
        assert state.present and state.encrypted and state.key_provider("pbkdf2") and not state.key_provider("openbao")
        assert not states["terraform.tfstate.backup"].present and not states["terraform.tfstate.backup"].encrypted
        assert not states["x"].present and th.parse_raw_state('') == {} and th.parse_raw_state(None) == {}
        clear = th.parse_raw_state('{"file":"s","keys":["lineage","resources","serial","version"],"providers":[]}')["s"]
        assert clear.present and not clear.encrypted
        both = th.parse_raw_state('{"file":"s","keys":["encrypted_data","resources"],"providers":[]}')["s"]
        assert not both.encrypted, "a file that still lists resources is not an encrypted state"

    def test_tfvars(self):
        text = ('# the values\ncolor = "teal"   # a comment\nport=8123\n  enabled = true // yes\n'
                'name = "a # b"\nlist = ["a", "b"]\nobject = {\n  inner = 1\n}\nbroken\nquote = "a\\"b"\n'
                'empty = ""\nratio = 1.5\n')
        assert th.tfvars_values(text) == {"color": "teal", "port": "8123", "enabled": "true", "name": "a # b",
                                          "inner": "1", "quote": 'a\\"b', "empty": "", "ratio": "1.5"}
        assert th.tfvars_values('') == {} and th.tfvars_values(None) == {}
        assert th.tfvars_values('port = 8123=== probe net_id') == {}


# ---------------------------------------------------------------------------
# the raw state files and the scan, on real files
# ---------------------------------------------------------------------------


@needs_jq
class TestRawStateUnderSh:
    def test_files(self, tmp_path):
        (tmp_path / th.STATE_FILE).write_text(json.dumps({
            "serial": 3, "lineage": "x", "meta": {"key_provider.pbkdf2.main": "e30="}, "encrypted_data": "AAAA",
            "encryption_version": "v0"}))
        (tmp_path / th.BACKUP_FILE).write_text(json.dumps({"version": 4, "serial": 1, "lineage": "x",
                                                           "resources": [], "outputs": {}}))
        (tmp_path / 'broken').write_text('{not json')
        out = _sh(th.raw_state_cmd(str(tmp_path) + '/', files=(th.STATE_FILE, th.BACKUP_FILE, 'broken', 'absent')))
        assert out.returncode == 0
        states = th.parse_raw_state(out.stdout)
        assert states[th.STATE_FILE].encrypted and states[th.STATE_FILE].key_provider("pbkdf2")
        assert states[th.BACKUP_FILE].present and not states[th.BACKUP_FILE].encrypted
        assert not states['broken'].present and not states['absent'].present and len(states) == 4


class TestSecretScanUnderSh:
    def test_files(self, tmp_path):
        secret = "p'a$s\"s w-0rd\\"
        d = tmp_path / 'project'
        (d / '.terraform' / 'providers').mkdir(parents=True)
        (d / 'sub dir').mkdir()
        (d / 'main.tf').write_text(f'password = "{secret}"\n')
        (d / '.terraform' / 'providers' / 'x').write_text(secret)
        (d / 'sub dir' / 'a b.txt').write_text(f"x{secret}y")
        (d / 'clean.tf').write_text('p\'a$s"s w-0rdX\n')
        (d / th.STATE_FILE).write_text('{"k": "LICENSE-1"}')
        out = _sh(th.secret_scan_cmd(str(d), {"password": secret, "license": "LICENSE-1", "dash": "-n", "none": "zz9"}))
        assert out.returncode == 0 and out.stderr == ''
        found = th.parse_secret_scan(out.stdout)
        assert {k: sorted(v) for k, v in found.items()} == {"password": ["main.tf", "sub dir/a b.txt"],
                                                            "license": [th.STATE_FILE]}

    def test_no_directory(self, tmp_path):
        out = _sh(th.secret_scan_cmd(str(tmp_path / 'absent'), {"password": "x"}))
        assert out.returncode == 0 and th.parse_secret_scan(out.stdout) is None

    def test_an_empty_project(self, tmp_path):
        assert th.parse_secret_scan(_sh(th.secret_scan_cmd(str(tmp_path), {"password": "x"})).stdout) == {}


# ---------------------------------------------------------------------------
# the command left waiting at its prompt
# ---------------------------------------------------------------------------


@needs_linux_proc
class TestHolder:
    def test_started_alive_then_gone(self, tmp_path, monkeypatch):
        bindir = tmp_path / 'bin'
        bindir.mkdir()
        (bindir / 'tofu').write_text('#!/bin/sh\necho "  Enter a value: "\nread answer\necho "answer: $answer"\n')
        (bindir / 'tofu').chmod(0o755)
        monkeypatch.setenv('PATH', f"{bindir}:{os.environ['PATH']}")
        project = tmp_path / 'project'
        project.mkdir()
        record, log = tmp_path / 'lab' / 'holder', tmp_path / 'lab' / 'holder.log'
        assert th.parse_holder(_sh(th.holder_cmd(str(record))).stdout) == "none"
        pid = None
        try:
            out = _sh(th.holder_start_cmd(str(project), str(record), str(log), wait=10))
            assert out.stdout.strip() == "1", (out.stdout, out.stderr)
            pid, start = record.read_text().split()
            pid = int(pid)
            assert Path(f'/proc/{pid}/cwd').resolve() == project.resolve()
            assert start == Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19]
            assert not Path(str(record) + '.pid').exists() and th.PROMPT in log.read_text()
            assert th.parse_holder(_sh(th.holder_cmd(str(record))).stdout) == "alive"
            os.kill(pid, signal.SIGTERM)
            for _ in range(50):
                if not Path(f'/proc/{pid}').exists():
                    break
                time.sleep(0.1)
            pid = None
            assert th.parse_holder(_sh(th.holder_cmd(str(record))).stdout) == "gone"
            assert "answer:" not in log.read_text(), "nothing was ever answered to the prompt"
        finally:
            if pid is not None:
                os.kill(pid, signal.SIGKILL)

    def test_another_process_with_the_recorded_pid_is_not_the_holder(self, tmp_path):
        record = tmp_path / 'holder'
        record.write_text(f"{os.getpid()} 1\n")
        assert th.parse_holder(_sh(th.holder_cmd(str(record))).stdout) == "gone"


# ---------------------------------------------------------------------------
# real outputs
# ---------------------------------------------------------------------------


class TestRealOutputs:
    def test_an_empty_directory(self):
        probe = th.parse_probe(_read('probe_empty'))
        assert probe.status == "empty" and not probe.present and not probe.initialised

    def test_variables_and_further_plans(self):
        probe = th.parse_probe(_read('probe_variables'))
        assert probe.present and probe.initialised and probe.valid is True and probe.errors == []
        assert probe.workspaces == ["default"] and probe.current_workspace == "default"
        container = probe.managed("docker_container")[0]
        assert container.address == "docker_container.app" and container.module == ''
        assert probe.outputs == {"container_name": container.value("name"),
                                 "url": f"http://infra:{container.value('ports')[0]['external']}/"}
        assert th.env_of(container)["APP_COLOR"] and probe.named("docker_container", container.value("name"))
        assert probe.plan.clean and probe.plan.text.startswith("No changes.")
        assert probe.plans["other"].changes and "must be replaced" in probe.plans["other"].text
        assert "Plan: 1 to add, 0 to change, 1 to destroy." in probe.plans["other"].text
        for key in ("badcolor", "badport"):
            assert probe.plans[key].refused_by_validation(), probe.plans[key]

    def test_a_module_called_with_for_each(self):
        probe = th.parse_probe(_read('probe_modules'))
        assert probe.module_source("service") == "./modules/service"
        inner = probe.managed("docker_container")
        assert len(inner) == 3 and all(r.name == "this" and r.index is None for r in inner)
        # the key of for_each is in the address of the module, not an index of the resource
        assert sorted(r.module for r in inner) == sorted(f'module.service["{key}"]' for key in probe.outputs["urls"])
        assert all(r.address == f"{r.module}.docker_container.this" for r in inner)
        for key, url in probe.outputs["urls"].items():
            [resource] = probe.managed("docker_container", module=f'module.service["{key}"]')
            assert url == f"http://infra:{resource.value('ports')[0]['external']}/"
        assert probe.managed("docker_image")[0].module == '' and probe.plan.clean

    def test_a_workspace(self):
        text = _read('probe_workspace')
        # with TF_WORKSPACE, the list is followed by a sentence whose last line is the one word "variable."
        assert "The active workspace is being overridden using the TF_WORKSPACE environment\nvariable." in text
        probe = th.parse_probe(text)
        assert probe.present and len(probe.workspaces) == 3 and probe.workspaces[0] == "default"
        assert probe.current_workspace in probe.workspaces[1:], "the workspace the probe was asked for"
        [container] = probe.managed("docker_container")
        assert container.value("name").endswith(f"-{probe.current_workspace}")
        assert th.env_of(container) == {"APP_NAME": probe.current_workspace} and probe.plan.clean

    def test_a_state_lock_held_and_a_mistake_in_the_files(self):
        probe = th.parse_probe(_read('probe_locked_broken'))
        assert probe.present and probe.valid is False
        assert probe.errors == ["Reference to undeclared resource"]
        # the state is read while another command holds its lock
        assert [r.address for r in probe.managed("docker_container")] == ["docker_container.portal"]
        assert probe.plan.refused and not probe.plan.refused_by_validation()
        assert "Error: Reference to undeclared resource" in probe.plan.text

    def test_an_encrypted_state_read_with_its_passphrase(self):
        probe = th.parse_probe(_read('probe_encrypted'))
        assert probe.present and probe.valid is True and probe.plan.clean
        cache = probe.managed("docker_container")[0]
        assert th.sensitive_marks(cache.sensitive.get("command")) and cache.sensitive["command"][-1] is True
        license_record = probe.at("terraform_data.license")
        assert th.sensitive_marks(license_record.sensitive.get("input")) and license_record.value("input")
        assert probe.plans["password"].changes
        raw = th.parse_raw_state(_read('raw_encrypted'))
        assert raw[th.STATE_FILE].encrypted and raw[th.STATE_FILE].key_provider("pbkdf2")
        assert not raw[th.BACKUP_FILE].present
        assert th.parse_secret_scan(_read('scan_encrypted')) == {}

    def test_a_clear_state_with_its_secrets(self):
        probe = th.parse_probe(_read('probe_clear'))
        cache = probe.managed("docker_container")[0]
        assert not th.sensitive_marks(cache.sensitive.get("command"))
        assert not th.sensitive_marks(probe.at("terraform_data.license").sensitive.get("input"))
        assert probe.plans["password"].refused, "a value for a variable that is not declared"
        raw = th.parse_raw_state(_read('raw_clear'))
        assert raw[th.STATE_FILE].present and not raw[th.STATE_FILE].encrypted
        assert raw[th.BACKUP_FILE].present and not raw[th.BACKUP_FILE].encrypted
        found = th.parse_secret_scan(_read('scan_clear'))
        assert sorted(found["password"]) == ["main.tf", th.STATE_FILE, th.BACKUP_FILE]
        assert sorted(found["license"]) == [th.STATE_FILE]
