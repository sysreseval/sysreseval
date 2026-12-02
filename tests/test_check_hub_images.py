"""Tests for scripts/check-hub-images: images/Makefile vs params.py, and Docker Hub (faked)."""
import importlib.machinery
import importlib.util
import sys
import types
import urllib.error
from pathlib import Path

import pytest

from SRE import params

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check-hub-images"


def _load_script():
    loader = importlib.machinery.SourceFileLoader("check_hub_images", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[loader.name] = module  # dataclasses look their module up while it runs
    loader.exec_module(module)
    return module


chi = _load_script()

MAKEFILE_TEXT = """SHELL := /bin/bash

VERSION   ?= 2.0
NAMESPACE ?= ns
# VERSION_b13 := 1.5
VERSION_c13 := 2.1  # a comment

IMAGES := a13 b13 \\
	c13

push-%:
\tdocker push $(NAMESPACE)/$*:$(call version,$*)
"""


def _fake_params(default="2.0", own=None, legacy=None, namespace="ns"):
    """An object with what compare() reads of params, sre_docker_image() following the same order."""
    fake = types.SimpleNamespace(default_docker_image_version=default,
                                 docker_image_versions=dict(own if own is not None else {"c13": "2.1"}),
                                 legacy_docker_image_versions=dict(legacy or {}),
                                 sre_docker_namespace=namespace)

    def sre_docker_image(name):
        version = fake.docker_image_versions.get(
            name, fake.legacy_docker_image_versions.get(name, fake.default_docker_image_version))
        return f"{fake.sre_docker_namespace}/{name}:{version}"

    fake.sre_docker_image = sre_docker_image
    return fake


def _makefile():
    return chi.read_makefile(MAKEFILE_TEXT)


# --- images/Makefile ------------------------------------------------------------------------------

class TestReadMakefile:

    def test_values(self):
        makefile = _makefile()
        assert makefile.namespace == "ns" and makefile.version == "2.0"
        assert makefile.images == ["a13", "b13", "c13"]          # continuation line joined
        assert makefile.own_versions == {"c13": "2.1"}            # commented line ignored, comment cut
        assert makefile.reference("a13") == "ns/a13:2.0"
        assert makefile.reference("c13") == "ns/c13:2.1"
        assert makefile.source_of("c13") == "VERSION_c13 := 2.1"
        assert makefile.source_of("a13") == "VERSION ?= 2.0"

    @pytest.mark.parametrize("line", ["VERSION   ?= 2.0", "NAMESPACE ?= ns", "IMAGES := a13 b13 \\"])
    def test_missing_line(self, line):
        with pytest.raises(chi.CheckError, match=line.split()[0]):
            chi.read_makefile(MAKEFILE_TEXT.replace(line, ""))

    def test_real_makefile_matches_params(self):
        """The references of the tree's images/Makefile are those params.sre_docker_image() gives."""
        makefile = chi.read_makefile(chi.MAKEFILE.read_text())
        assert makefile.images
        for name in makefile.images:
            assert makefile.reference(name) == params.sre_docker_image(name), name


# --- images/Makefile vs params.py -----------------------------------------------------------------

class TestCompare:

    def test_agree(self):
        rows, discrepancies = chi.compare(_makefile(), _fake_params(), ["a13", "b13", "c13"])
        assert discrepancies == []
        assert [(r.makefile_ref, r.params_ref) for r in rows] == [
            ("ns/a13:2.0", "ns/a13:2.0"), ("ns/b13:2.0", "ns/b13:2.0"), ("ns/c13:2.1", "ns/c13:2.1")]

    def test_own_version_differs(self):
        _, discrepancies = chi.compare(_makefile(), _fake_params(own={"c13": "2.0.1"}), ["c13"])
        assert discrepancies == ['c13: images/Makefile VERSION_c13 := 2.1, '
                                 'params.py docker_image_versions["c13"] = "2.0.1"']

    def test_own_version_missing_in_params(self):
        _, discrepancies = chi.compare(_makefile(), _fake_params(own={}), ["c13"])
        assert discrepancies == ['c13: images/Makefile VERSION_c13 := 2.1, '
                                 'params.py default_docker_image_version = "2.0"']

    def test_legacy_entry_shadows_an_image(self):
        _, discrepancies = chi.compare(_makefile(), _fake_params(legacy={"a13": "1.0"}), ["a13"])
        assert discrepancies == ['a13: images/Makefile VERSION ?= 2.0, '
                                 'params.py legacy_docker_image_versions["a13"] = "1.0"']

    def test_default_differs(self):
        rows, discrepancies = chi.compare(_makefile(), _fake_params(default="1.9"), ["a13", "c13"])
        assert discrepancies == ['a13: images/Makefile VERSION ?= 2.0, '
                                 'params.py default_docker_image_version = "1.9"']
        assert rows[0].params_ref == "ns/a13:1.9"

    def test_namespace_differs(self):
        rows, discrepancies = chi.compare(_makefile(), _fake_params(namespace="other"), ["a13"])
        assert discrepancies == ['namespace: images/Makefile NAMESPACE ?= ns, '
                                 'params.py sre_docker_namespace = "other"']
        assert rows[0].params_ref == "other/a13:2.0"
        _, discrepancies = chi.compare(_makefile(), _fake_params(namespace="other"), ["a13"],
                                       compare_namespaces=False)
        assert discrepancies == []

    def test_params_image_not_built(self):
        _, discrepancies = chi.compare(_makefile(), _fake_params(own={"c13": "2.1", "z13": "3"}), ["a13"])
        assert discrepancies == ['params.py docker_image_versions["z13"]: not an image of IMAGES '
                                 'in images/Makefile']


# --- Docker Hub -----------------------------------------------------------------------------------

def _tag(*archs, pushed="2026-11-30T09:21:00.5Z"):
    return {"images": [{"architecture": arch} for arch in archs], "tag_last_pushed": pushed}


class FakeHub:
    """Answers of the Docker Hub API by repository: tags present (name -> body) or no repository."""

    def __init__(self, repositories, fail=None):
        self.repositories = repositories  # "ns/repo" -> {tag: body}
        self.fail = fail                  # an exception raised for every request
        self.urls = []

    def __call__(self, url):
        self.urls.append(url)
        if self.fail:
            raise self.fail
        path = url[len(chi.HUB_API + "/repositories/"):]
        namespace, repository, rest = path.split("/", 2)
        tags = self.repositories.get(f"{namespace}/{repository}")
        if tags is None:
            return 404, None
        if rest.startswith("tags?"):
            return 200, {"results": [{"name": name} for name in reversed(list(tags))]}
        tag = rest[len("tags/"):]
        return (200, tags[tag]) if tag in tags else (404, None)


@pytest.fixture
def hub(monkeypatch):
    def install(repositories, fail=None):
        fake = FakeHub(repositories, fail)
        monkeypatch.setattr(chi, "http_get", fake)
        return fake
    return install


class TestCheckTag:

    def test_ok(self, hub):
        hub({"ns/a13": {"2.0": _tag("amd64", "unknown")}})
        assert chi.check_tag("ns/a13:2.0", "amd64") == chi.HubResult(chi.OK, "amd64, 2026-11-30")

    def test_wrong_arch(self, hub):
        hub({"ns/a13": {"2.0": _tag("arm64")}})
        result = chi.check_tag("ns/a13:2.0", "amd64")
        assert result.status == chi.WRONG_ARCH and "no amd64 image, has: arm64" in result.detail

    def test_missing_lists_the_tags(self, hub):
        hub({"ns/a13": {"1.36": _tag("amd64"), "1.37": _tag("amd64")}})
        assert chi.check_tag("ns/a13:2.0", "amd64") == chi.HubResult(chi.MISSING, "on Docker Hub: 1.37 1.36")

    def test_no_repository(self, hub):
        hub({})
        assert chi.check_tag("ns/a13:2.0", "amd64").status == chi.NO_REPOSITORY

    def test_network_error(self, hub):
        hub({}, fail=urllib.error.URLError("no route"))
        result = chi.check_tag("ns/a13:2.0", "amd64")
        assert result.status == chi.ERROR and "no route" in result.detail

    def test_http_error(self, monkeypatch):
        monkeypatch.setattr(chi, "http_get", lambda url: (429, None))
        assert chi.check_tag("ns/a13:2.0", "amd64") == chi.HubResult(chi.ERROR, "HTTP 429 for ns/a13:2.0")


class TestCheckHub:

    def test_both_references_asked_when_they_differ(self, hub):
        fake = hub({"ns/c13": {"2.1": _tag("amd64")}})
        rows, _ = chi.compare(_makefile(), _fake_params(own={}), ["c13"])
        chi.check_hub(rows, "amd64")
        assert {ref: result.status for ref, result in rows[0].hub.items()} == {
            "ns/c13:2.1": chi.OK, "ns/c13:2.0": chi.MISSING}
        assert any(url.endswith("/ns/c13/tags/2.1") for url in fake.urls)
        assert any(url.endswith("/ns/c13/tags/2.0") for url in fake.urls)

    def test_one_request_when_they_agree(self, hub):
        fake = hub({"ns/a13": {"2.0": _tag("amd64")}})
        rows, _ = chi.compare(_makefile(), _fake_params(), ["a13"])
        chi.check_hub(rows, "amd64")
        assert fake.urls == [f"{chi.HUB_API}/repositories/ns/a13/tags/2.0"]

    def test_other_namespace(self, hub):
        fake = hub({"sretest/a13": {"2.0": _tag("amd64")}})
        rows, _ = chi.compare(_makefile(), _fake_params(), ["a13"])
        chi.check_hub(rows, "amd64", namespace="sretest")
        assert list(rows[0].hub) == ["sretest/a13:2.0"] and rows[0].hub["sretest/a13:2.0"].status == chi.OK
        assert fake.urls == [f"{chi.HUB_API}/repositories/sretest/a13/tags/2.0"]


class TestReport:

    def test_missing_gives_the_push_command(self, hub, capsys):
        hub({"ns/a13": {"2.0": _tag("amd64")}, "ns/b13": {"1.9": _tag("amd64")}})
        rows, discrepancies = chi.compare(_makefile(), _fake_params(), ["a13", "b13"])
        chi.check_hub(rows, "amd64")
        assert chi.report(rows, discrepancies, hub=True) == chi.EXIT_PROBLEM
        out = capsys.readouterr().out
        assert "MISSING (on Docker Hub: 1.9)" in out
        assert "2 images: 1 missing on Docker Hub, images/Makefile and params.py agree" in out
        assert "make -C images b13 push-b13" in out

    def test_discrepancy(self, capsys):
        rows, discrepancies = chi.compare(_makefile(), _fake_params(default="1.9"), ["a13"])
        assert chi.report(rows, discrepancies, hub=False) == chi.EXIT_PROBLEM
        out = capsys.readouterr().out
        assert "images/Makefile and params.py disagree:" in out and "1 discrepancy" in out

    def test_error_wins(self, hub, capsys):
        hub({}, fail=OSError("down"))
        rows, discrepancies = chi.compare(_makefile(), _fake_params(), ["a13"])
        chi.check_hub(rows, "amd64")
        assert chi.report(rows, discrepancies, hub=True) == chi.EXIT_ERROR
        assert "1 request failed" in capsys.readouterr().out


# --- the command on this tree ---------------------------------------------------------------------

class TestMain:

    def test_no_hub_on_this_tree(self, capsys):
        assert chi.main(["--no-hub"]) == chi.EXIT_OK
        out = capsys.readouterr().out
        assert "images/Makefile and params.py agree" in out and "Docker Hub" not in out

    def test_all_present(self, hub, capsys):
        makefile = chi.read_makefile(chi.MAKEFILE.read_text())
        hub({f"{makefile.namespace}/{name}": {makefile.version_of(name): _tag("amd64")}
             for name in makefile.images})
        assert chi.main([]) == chi.EXIT_OK
        assert "0 missing on Docker Hub" in capsys.readouterr().out

    def test_one_missing(self, hub, capsys):
        makefile = chi.read_makefile(chi.MAKEFILE.read_text())
        name = makefile.images[0]
        hub({f"{makefile.namespace}/{name}": {"0.1": _tag("amd64")}})
        assert chi.main([name]) == chi.EXIT_PROBLEM
        assert f"push-{name}" in capsys.readouterr().out

    def test_request_failed(self, hub, capsys):
        hub({}, fail=urllib.error.URLError("offline"))
        assert chi.main([chi.read_makefile(chi.MAKEFILE.read_text()).images[0]]) == chi.EXIT_ERROR
        capsys.readouterr()

    def test_unknown_image(self, capsys):
        assert chi.main(["--no-hub", "no-such-image"]) == chi.EXIT_ERROR
        assert "not an image of IMAGES" in capsys.readouterr().err
