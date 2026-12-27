"""Tests for scripts/list-images: the parents read in the Dockerfiles, the dependents, the projects
counted in a lab directory, the sizes (Docker Hub faked), and the table."""
import importlib.machinery
import importlib.util
import os
import sys
import types
from pathlib import Path

import pytest

from SRE import params

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "list-images"


def _load_script():
    loader = importlib.machinery.SourceFileLoader("list_images", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module  # dataclasses look their module up while it runs
    loader.exec_module(module)
    return module


li = _load_script()

CHILD = """ARG VERSION=latest
# the version of the parent
ARG PARENT_VERSION=${VERSION}
ARG NAMESPACE=sysreseval
FROM ${NAMESPACE}/%s:${PARENT_VERSION}
ARG VERSION
RUN true
"""

LAB = """from dataclasses import dataclass
from SRE.lib_sre import Data0, NetScheme0
from SRE.params import sre_docker_image
{head}

@dataclass(slots=True)
class Data(Data0):
    value: int = 0

    @classmethod
    def generate(cls):
        {generate}


class NetScheme(NetScheme0):
    _machine_specs = {machines}
    _network_specs = {{'lan': {{}}}}
    _topology = {{'lan': list(_machine_specs)}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
"""


def _lab(machines="{'router': {}, 'client': {}}", head="", generate="return cls(value=42)"):
    return LAB.format(machines=machines, head=head, generate=generate)


def _write(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def lab_dir(tmp_path, monkeypatch):
    """An empty lab directory; the parameters the script sets come back after the test."""
    for name in ("lab_dir", "lib_dir"):
        monkeypatch.setattr(params, name, getattr(params, name))
    directory = tmp_path / "lab"
    directory.mkdir()
    return directory


class TestReadParents:

    def test_an_image_of_ours(self):
        assert li.read_parents(CHILD % "init13", "ns") == li.Parents("init13")

    def test_an_image_from_elsewhere_keeps_its_tag(self):
        assert li.read_parents("FROM debian:13\nARG VERSION\n", "ns") == li.Parents("debian:13")
        assert li.read_parents("FROM kathara/base\n", "ns") == li.Parents("kathara/base")

    def test_the_last_stage_counts(self):
        text = CHILD % "init13" + "FROM debian:13 AS build\nRUN make\nFROM ${NAMESPACE}/base13:1\nCOPY --from=build /a /a\n"
        assert li.read_parents(text, "ns") == li.Parents("base13", ["init13", "debian:13"])

    def test_a_stage_built_from_another_stage(self):
        text = ("ARG NAMESPACE=x\nFROM $NAMESPACE/init13:1 AS tools\nFROM debian:13-slim AS box\n"
                "FROM tools AS k3s\nFROM Tools\n")
        assert li.read_parents(text, "ns") == li.Parents("init13", ["debian:13-slim"])

    def test_options_continuation_lines_and_scratch(self):
        text = "FROM --platform=linux/amd64 \\\n  debian:13 as build\nFROM scratch\n"
        assert li.read_parents(text, "ns") == li.Parents(None, ["debian:13"])

    def test_python_code_of_a_heredoc_is_no_from_line(self):
        text = "FROM debian:13\nRUN python3 <<EOF\nfrom os import path\nEOF\n"
        assert li.read_parents(text, "ns") == li.Parents("debian:13")

    def test_no_from_line(self, tmp_path):
        _write(tmp_path / "a" / "Dockerfile", "RUN true\n")
        with pytest.raises(li.ListError, match="Dockerfile: no FROM line"):
            li.read_all_parents(["a"], "ns", tmp_path)

    def test_no_dockerfile(self, tmp_path):
        with pytest.raises(li.ListError, match="cannot read .*Dockerfile"):
            li.read_all_parents(["a"], "ns", tmp_path)


class TestDependencies:
    PARENTS = {"base": li.Parents("debian:13", ["debian:13"]),
               "init": li.Parents("base"),
               "web": li.Parents("init", ["init", "debian:13", "debian:13-slim"]),
               "obs": li.Parents("web"),
               "tool": li.Parents(None, ["init"])}

    def test_chain(self):
        assert li.chain_of("obs", self.PARENTS) == ["web", "init", "base", "debian:13"]
        assert li.chain_of("tool", self.PARENTS) == []

    def test_build_only(self):
        assert li.build_only("web", self.PARENTS) == ["debian:13-slim"]
        assert li.build_only("base", self.PARENTS) == []
        assert li.build_only("tool", self.PARENTS) == ["init"]

    def test_dependents_direct_or_not_each_once(self):
        assert li.count_dependents(self.PARENTS) == {
            "base": 4, "init": 3, "web": 1, "debian:13": 5, "debian:13-slim": 2}

    def test_the_images_of_this_tree(self):
        makefile = li.load_check_hub_images().read_makefile((li.IMAGES_DIR / "Makefile").read_text())
        parents = li.read_all_parents(makefile.images, makefile.namespace, li.IMAGES_DIR)
        text = (li.IMAGES_DIR / "Makefile").read_text()
        for name in makefile.images:
            chain = li.chain_of(name, parents)
            assert chain and chain[-1] not in makefile.images, f"{name}: {chain}"
            # the rule `<image>: <parent>` of the Makefile builds the parent first
            rule = next(line for line in text.splitlines() if line.startswith(f"{name}:"))
            built_first = [word for word in rule.partition(":")[2].split() if word in makefile.images]
            assert built_first == [image for image in chain[:1] if image in makefile.images]


class TestSplitImage:
    @pytest.mark.parametrize("reference, expected", [
        ("ns/base13:1.38", ("ns/base13", "1.38")),
        ("debian", ("debian", "latest")),
        ("registry:5000/ns/web", ("registry:5000/ns/web", "latest")),
        ("registry:5000/ns/web:2@sha256:abc", ("registry:5000/ns/web", "2")),
    ])
    def test_split(self, reference, expected):
        assert li.split_image(reference) == expected


class TestReadUsage:

    def test_the_image_of_each_machine(self, lab_dir):
        _write(lab_dir / "a.py", _lab("{'r1': {'image': sre_docker_image('netdev13')}, "
                                      "'r2': {'image': sre_docker_image('netdev13')}, 'pc': {}}"))
        _write(lab_dir / "sub" / "b.py", _lab())
        usage = li.read_usage(lab_dir)
        assert usage.projects == 2
        assert usage.counts == {"netdev13": 1, "base13": 2}     # two machines, one project

    def test_default_image_of_the_lab(self, lab_dir):
        _write(lab_dir / "a.py", _lab(head="default_image = sre_docker_image('init12')"))
        assert li.read_usage(lab_dir).counts == {"init12": 1}

    def test_an_image_from_elsewhere_and_a_former_one(self, lab_dir):
        _write(lab_dir / "a.py", _lab("{'a': {'image': 'debian:11'}, 'b': {'image': 'debian'}, "
                                      "'c': {'image': sre_docker_image('routing-frr')}}"))
        usage = li.read_usage(lab_dir)
        assert usage.counts == {"debian": 1, "routing-frr": 1}
        assert usage.references["debian"] == {"debian:11", "debian:latest"}
        assert usage.references["routing-frr"] == {params.sre_docker_image("routing-frr")}

    def test_an_image_of_ours_that_only_the_source_names(self, lab_dir):
        """The machine of another flavor; an image of the subject of the lab is none of its own."""
        _write(lab_dir / "a.py", _lab(head="OTHER = {'image': sre_docker_image('web13')}\n"
                                           "SERVICE = {'image': 'nginx:alpine'}"))
        assert li.read_usage(lab_dir).counts == {"base13": 1, "web13": 1}

    def test_a_file_under_several_names_counts_once(self, lab_dir):
        _write(lab_dir / "a.py", _lab())
        _write(lab_dir / "tp" / "srelab.py", _lab())
        (lab_dir / "_HIDDEN_x").mkdir()
        (lab_dir / "_HIDDEN_x" / "a.py").symlink_to("../a.py")
        (lab_dir / "_HIDDEN_x" / "tp").symlink_to("../tp")
        usage = li.read_usage(lab_dir)
        assert (usage.projects, usage.counts) == (2, {"base13": 2})

    def test_hidden_labs_count(self, lab_dir):
        _write(lab_dir / "_DRAFT_misc" / "a.py", _lab())
        assert li.read_usage(lab_dir).projects == 1

    def test_a_helper_module_is_no_project(self, lab_dir, capsys):
        _write(lab_dir / "helper.py", "print('imported')\nIMAGE = 'debian:11'\n")
        usage = li.read_usage(lab_dir)
        assert (usage.projects, usage.counts) == (0, {})
        assert capsys.readouterr() == ("", "")

    @pytest.mark.parametrize("change, problem", [
        ({"generate": "raise RuntimeError('no generation here')"}, "RuntimeError: no generation here"),
        ({"head": "import no_such_module_of_sre"}, "No module named 'no_such_module_of_sre'"),
        ({"head": "raise SystemExit(3)"}, "SystemExit: 3"),
    ])
    def test_a_lab_that_cannot_be_built_counts_from_its_source(self, lab_dir, capsys, change, problem):
        _write(lab_dir / "a.py", _lab("{'a': {'image': sre_docker_image('ad13')}}", **change))
        usage = li.read_usage(lab_dir)
        assert (usage.projects, usage.counts) == (1, {"ad13": 1})
        out, err = capsys.readouterr()
        assert out == "" and len(err.splitlines()) == 1
        assert "a.py" in err and problem in err and "ad13" in err


class FakeHub:
    """http_get() of check-hub-images: *tags* = {"namespace/repository:tag": answer}, an answer being
    the sizes by architecture, an HTTP status, or an exception to raise; 404 for any other."""

    def __init__(self, tags):
        self.tags = tags
        self.asked = []

    def __call__(self, url):
        path = url.removeprefix("https://hub.docker.com/v2/repositories/")
        reference = path.replace("/tags/", ":")
        self.asked.append(reference)
        answer = self.tags.get(reference, 404)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return answer, None
        return 200, {"images": [{"architecture": arch, "size": size} for arch, size in answer.items()]}


@pytest.fixture
def hub(monkeypatch):
    def install(tags):
        fake = FakeHub(tags)
        monkeypatch.setattr(li.load_check_hub_images(), "http_get", fake)
        return fake
    return install


class TestReadSizes:

    def _sizes(self, *references):
        return li.read_sizes(list(references), li.load_check_hub_images())

    def test_the_size_for_amd64(self, hub, capsys):
        hub({"ns/a:1": {"arm64": 5_000_000, "amd64": 933_161_000}, "ns/b:2": {"amd64": 2_102_400_000}})
        assert self._sizes("ns/a:1", "ns/b:2") == {"ns/a:1": "933 MB", "ns/b:2": "2102 MB"}
        assert capsys.readouterr() == ("", "")

    def test_not_on_docker_hub(self, hub, capsys):
        hub({"ns/arm:1": {"arm64": 5_000_000}, "ns/none:1": {}})
        assert set(self._sizes("ns/a:1", "ns/arm:1", "ns/none:1").values()) == {li.NOT_ON_HUB}
        assert capsys.readouterr().err == ""

    def test_the_repository_of_an_image_from_elsewhere(self, hub):
        fake = hub({"library/debian:11": {"amd64": 53_000_000}, "x/y:1": {"amd64": 7_000_000}})
        assert self._sizes("debian:11", "docker.io/x/y:1") == {"debian:11": "53 MB", "docker.io/x/y:1": "7 MB"}
        # the images of another registry are not asked to Docker Hub
        assert set(self._sizes("quay.io/x/y:1", "host:5000/y:1", "localhost/y:1").values()) == {li.NOT_ON_HUB}
        assert sorted(fake.asked) == ["library/debian:11", "x/y:1"]

    def test_requests_that_fail_give_one_warning(self, hub, capsys):
        hub({"ns/a:1": OSError("no route"), "ns/b:1": 500, "ns/c:1": {"amd64": 9_000_000}})
        assert self._sizes("ns/a:1", "ns/b:1", "ns/c:1") == {"ns/a:1": "?", "ns/b:1": "?", "ns/c:1": "9 MB"}
        out, err = capsys.readouterr()
        assert out == "" and len(err.splitlines()) == 1
        assert "2 of 3 images" in err and "ns/a:1: OSError: no route" in err


class TestMain:

    @pytest.fixture(autouse=True)
    def _images(self, tmp_path, monkeypatch, lab_dir, hub):
        images = tmp_path / "images"
        _write(images / "Makefile", f"VERSION ?= 2.0\nNAMESPACE ?= {params.sre_docker_namespace}\n"
                                    "VERSION_web13 := 2.1\nIMAGES := base13 init13 web13\n")
        _write(images / "base13" / "Dockerfile", "FROM debian:13\n")
        _write(images / "init13" / "Dockerfile", CHILD % "base13")
        _write(images / "web13" / "Dockerfile", (CHILD % "init13").replace(
            "FROM ", "FROM debian:13-slim AS build\nFROM "))
        monkeypatch.setattr(li, "IMAGES_DIR", images)
        self.images = images
        _write(lab_dir / "a.py", _lab("{'a': {'image': sre_docker_image('web13')}, "
                                      "'b': {'image': sre_docker_image('routing-frr')}}"))
        _write(lab_dir / "sub" / "b.py", _lab())
        namespace = params.sre_docker_namespace
        self.hub = hub({f"{namespace}/base13:2.0": {"amd64": 933_161_000}, f"{namespace}/init13:2.0": OSError("cut"),
                        params.sre_docker_image("routing-frr"): {"amd64": 1_009_000_000}})

    def test_the_table(self, lab_dir, capsys):
        assert li.main([str(lab_dir)]) == li.EXIT_OK
        out, err = capsys.readouterr()
        frr = params.legacy_docker_image_versions["routing-frr"]
        cells = [[cell.strip() for cell in line.split("  ") if cell.strip()] for line in out.splitlines()]
        assert cells == [
            ["IMAGE", "VERSION", "SIZE", "DEPENDS ON", "DEPENDENTS", "PROJECTS"],
            ["base13", "2.0", "933 MB", "debian:13", "2", "1"],
            ["init13", "2.0", "?", "base13 < debian:13", "1", "0"],
            ["web13", "2.1", "-", "init13 < base13 < debian:13 (build: debian:13-slim)", "0", "1"],
            ["routing-frr", frr, "1009 MB", "- (not in images/)", "0", "1"],
            [], [f"2 projects in {lab_dir}"], [li.SIZE_LEGEND]]
        assert len({len(line) for line in out.splitlines()[:5]}) == 1       # the columns are lined up
        assert len(err.splitlines()) == 1 and "1 of 4 images" in err

    def test_without_docker_hub(self, lab_dir, capsys):
        assert li.main(["--no-hub", str(lab_dir)]) == li.EXIT_OK
        out, err = capsys.readouterr()
        cells = [[cell.strip() for cell in line.split("  ") if cell.strip()] for line in out.splitlines()]
        assert cells[:2] == [["IMAGE", "VERSION", "DEPENDS ON", "DEPENDENTS", "PROJECTS"],
                             ["base13", "2.0", "debian:13", "2", "1"]]
        assert out.endswith(f"\n2 projects in {lab_dir}\n")
        assert (self.hub.asked, err) == ([], "")

    def test_an_image_used_under_two_tags(self, lab_dir, capsys):
        self.hub.tags |= {"library/debian:11": {"amd64": 53_000_000}, "library/debian:12": {"amd64": 48_000_000}}
        _write(lab_dir / "two" / "c.py", _lab("{'a': {'image': 'debian:12'}, 'b': {'image': 'debian:11'}}"))
        assert li.main([str(lab_dir / "two")]) == li.EXIT_OK
        line = next(line for line in capsys.readouterr().out.splitlines() if line.startswith("debian"))
        assert line.split("  ")[0] == "debian" and "11, 12" in line and "53 MB, 48 MB" in line and line.endswith(" 1")

    def test_a_directory_below(self, lab_dir, capsys):
        assert li.main([str(lab_dir / "sub")]) == li.EXIT_OK
        out = capsys.readouterr().out
        assert f"\n1 project in {lab_dir / 'sub'}\n" in out and "routing-frr" not in out

    def test_the_default_directory(self, lab_dir, monkeypatch, capsys):
        assert li.DEFAULT_LAB_DIR == SCRIPT.parent.parent / "lab"
        # the default of the option is read when main() runs
        monkeypatch.setattr(li, "DEFAULT_LAB_DIR", lab_dir)
        assert li.main([]) == li.EXIT_OK
        assert f"2 projects in {lab_dir}" in capsys.readouterr().out

    def test_no_such_directory(self, lab_dir, capsys):
        for path in (lab_dir / "none", lab_dir / "a.py"):
            assert li.main([str(path)]) == li.EXIT_ERROR
            assert capsys.readouterr() == ("", f"list-images: not a directory: {path}\n")

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads every directory")
    def test_a_directory_that_cannot_be_read(self, lab_dir, capsys):
        (lab_dir / "sub").chmod(0)
        try:
            assert li.main([str(lab_dir / "sub")]) == li.EXIT_ERROR
        finally:
            (lab_dir / "sub").chmod(0o755)
        assert "cannot read the directory" in capsys.readouterr().err

    def test_a_makefile_or_a_dockerfile_that_cannot_be_read(self, lab_dir, capsys):
        (self.images / "web13" / "Dockerfile").unlink()
        assert li.main([str(lab_dir)]) == li.EXIT_ERROR
        assert "web13/Dockerfile" in capsys.readouterr().err
        _write(self.images / "Makefile", "VERSION ?= 2.0\n")
        assert li.main([str(lab_dir)]) == li.EXIT_ERROR
        assert "no NAMESPACE line" in capsys.readouterr().err


class TestRunInVenv:
    """The script runs again with the Python of the venv of its tree."""

    @pytest.fixture
    def runs(self, tmp_path, monkeypatch):
        runs = []
        monkeypatch.setattr(li, "VENV_DIR", tmp_path / "venv")
        monkeypatch.setattr(li.os, "execv", lambda path, argv: runs.append((path, argv)))
        monkeypatch.setattr(li, "sys", types.SimpleNamespace(prefix="/usr", argv=["list-images", "lab/sre"]))
        return runs

    def test_no_venv(self, runs):
        li.run_in_venv()
        assert runs == []

    def test_another_python(self, runs, tmp_path):
        python = tmp_path / "venv" / "bin" / "python3"
        _write(python, "")
        python.chmod(0o755)
        li.run_in_venv()
        assert runs == [(python, [str(python), "-W", "ignore", "list-images", "lab/sre"])]

    def test_already_the_one_of_the_venv(self, runs, tmp_path):
        python = tmp_path / "venv" / "bin" / "python3"
        _write(python, "")
        python.chmod(0o755)
        li.sys.prefix = str(tmp_path / "venv")
        li.run_in_venv()
        assert runs == []
